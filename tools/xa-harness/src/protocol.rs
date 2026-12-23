use crate::engine::{
    AgentEngine, ControlMessage, RuntimeBridge, SessionConfig, SessionInit, SessionOutcome,
};
use crate::error::HarnessError;
use crate::llm::HttpLlmClient;
use crate::sandbox::{now_iso, safe_name, write_json_atomic};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Stdin, Stdout, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Clone)]
struct BridgeShared {
    writer: Arc<Mutex<Stdout>>,
    pending_rpc: Arc<Mutex<HashMap<u64, mpsc::Sender<Result<Value, HarnessError>>>>>,
    control_queue: Arc<Mutex<VecDeque<ControlMessage>>>,
    pause: Arc<(Mutex<bool>, Condvar)>,
    cancelled: Arc<AtomicBool>,
    pending_approvals: Arc<Mutex<HashMap<String, mpsc::Sender<ControlMessage>>>>,
}

fn rpc_result_from_message(msg: &Value) -> Result<Value, HarnessError> {
    if msg.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
    }
    let err = msg.get("error").cloned().unwrap_or_else(|| json!({}));
    let code = err
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or("rpc.failed")
        .to_string();
    let message = err
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or("rpc failed")
        .to_string();
    let mut herr = HarnessError::new(code, message);
    herr.gate = err
        .get("gate")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    herr.detail = err.get("detail").cloned();
    Err(herr)
}

impl BridgeShared {
    fn write_line(&self, value: &Value) -> Result<(), HarnessError> {
        let text = serde_json::to_string(value)?;
        let mut writer = self.writer.lock().unwrap();
        writeln!(writer, "{}", text).map_err(HarnessError::from)?;
        writer.flush().map_err(HarnessError::from)?;
        Ok(())
    }

    fn emit_event(&self, kind: &str, data: Value) {
        if let Err(e) = self.write_line(&json!({
            "type": "event",
            "kind": kind,
            "data": data
        })) {
            eprintln!("xa-harness: failed to emit event {}: {}", kind, e);
        }
    }

    fn handle_eof(&self) {
        self.cancelled.store(true, Ordering::Release);
        {
            let mut paused = self.pause.0.lock().unwrap();
            *paused = false;
            self.pause.1.notify_all();
        }
        let pending: Vec<_> = {
            let mut pending = self.pending_rpc.lock().unwrap();
            pending.drain().collect()
        };
        for (_, tx) in pending {
            let _ = tx.send(Err(HarnessError::new(
                "rpc.closed",
                "host closed stdin while waiting for rpc.result",
            )));
        }
        self.pending_approvals.lock().unwrap().clear();
    }

    fn handle_line(&self, trimmed: &str) {
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("xa-harness: invalid JSON from host: {}", e);
                return;
            }
        };
        match msg.get("type").and_then(|v| v.as_str()).unwrap_or("") {
            "rpc.result" => {
                let msg_id = msg.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
                let sender = self.pending_rpc.lock().unwrap().remove(&msg_id);
                match sender {
                    Some(tx) => {
                        let _ = tx.send(rpc_result_from_message(&msg));
                    }
                    None => eprintln!("xa-harness: ignored rpc.result for unknown id {}", msg_id),
                }
            }
            "control.steer" => {
                let text = msg
                    .get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if text.trim().is_empty() {
                    eprintln!("xa-harness: ignored control.steer without text");
                    return;
                }
                let target_role = msg
                    .get("target_role")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.to_string());
                self.control_queue
                    .lock()
                    .unwrap()
                    .push_back(ControlMessage::Steer {
                        target_role: target_role.clone(),
                        text: text.clone(),
                    });
                self.emit_event(
                    "agent.control",
                    json!({"action": "steer", "target_role": target_role, "text": text}),
                );
            }
            "control.pause" => {
                *self.pause.0.lock().unwrap() = true;
                self.emit_event("agent.control", json!({"action": "paused"}));
            }
            "control.resume" => {
                {
                    let mut paused = self.pause.0.lock().unwrap();
                    *paused = false;
                    self.pause.1.notify_all();
                }
                self.emit_event("agent.control", json!({"action": "resumed"}));
            }
            "control.cancel" => {
                let reason = msg
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                self.cancelled.store(true, Ordering::Release);
                {
                    let mut paused = self.pause.0.lock().unwrap();
                    *paused = false;
                    self.pause.1.notify_all();
                }
                let approvals: Vec<_> = {
                    let mut pending = self.pending_approvals.lock().unwrap();
                    pending.drain().collect()
                };
                for (request_id, tx) in approvals {
                    let _ = tx.send(ControlMessage::ApprovalResponse {
                        request_id,
                        decision: "deny".into(),
                        scope: None,
                        choice: None,
                    });
                }
                self.emit_event(
                    "agent.control",
                    json!({"action": "cancelled", "reason": reason}),
                );
            }
            "control.approval" => {
                let request_id = msg
                    .get("request_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if request_id.is_empty() {
                    eprintln!("xa-harness: ignored control.approval without request_id");
                    return;
                }
                let decision = msg
                    .get("decision")
                    .and_then(|v| v.as_str())
                    .unwrap_or("deny")
                    .to_string();
                let scope = msg
                    .get("scope")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let choice = msg
                    .get("choice")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let sender = self
                    .pending_approvals
                    .lock()
                    .unwrap()
                    .remove(&request_id);
                match sender {
                    Some(tx) => {
                        let _ = tx.send(ControlMessage::ApprovalResponse {
                            request_id,
                            decision,
                            scope,
                            choice,
                        });
                    }
                    None => eprintln!(
                        "xa-harness: ignored approval for unknown request {}",
                        request_id
                    ),
                }
            }
            other => eprintln!("xa-harness: ignored unknown host message type {:?}", other),
        }
    }
}

pub struct StdioBridge {
    reader: Option<BufReader<Stdin>>,
    next_id: AtomicU64,
    interactive: Arc<AtomicBool>,
    shared: BridgeShared,
}

impl StdioBridge {
    pub fn new() -> Self {
        Self {
            reader: Some(BufReader::new(std::io::stdin())),
            next_id: AtomicU64::new(0),
            interactive: Arc::new(AtomicBool::new(false)),
            shared: BridgeShared {
                writer: Arc::new(Mutex::new(std::io::stdout())),
                pending_rpc: Arc::new(Mutex::new(HashMap::new())),
                control_queue: Arc::new(Mutex::new(VecDeque::new())),
                pause: Arc::new((Mutex::new(false), Condvar::new())),
                cancelled: Arc::new(AtomicBool::new(false)),
                pending_approvals: Arc::new(Mutex::new(HashMap::new())),
            },
        }
    }

    pub fn read_init(&mut self) -> Result<SessionInit, HarnessError> {
        let reader = self
            .reader
            .as_mut()
            .ok_or_else(|| HarnessError::new("protocol.init", "stdin reader already started"))?;
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| HarnessError::new("protocol.init", e.to_string()))?;
        if n == 0 {
            return Err(HarnessError::new(
                "protocol.init",
                "stdin closed before session.init",
            ));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Err(HarnessError::new("protocol.init", "empty session.init line"));
        }
        let value: Value = serde_json::from_str(trimmed)
            .map_err(|e| HarnessError::new("protocol.init", format!("invalid session.init JSON: {}", e)))?;
        if value.get("type").and_then(|v| v.as_str()) != Some("session.init") {
            return Err(HarnessError::new(
                "protocol.init",
                "first message must be type=session.init",
            ));
        }
        let init: SessionInit = serde_json::from_value(value)
            .map_err(|e| HarnessError::new("protocol.init", format!("invalid session.init: {}", e)))?;
        Ok(init)
    }

    pub fn start_reader(&mut self, interactive: bool) {
        self.interactive.store(interactive, Ordering::Release);
        let Some(mut reader) = self.reader.take() else {
            return;
        };
        let shared = self.shared.clone();
        thread::spawn(move || {
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => {
                        shared.handle_eof();
                        break;
                    }
                    Ok(_) => {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() {
                            shared.handle_line(trimmed);
                        }
                    }
                    Err(e) => {
                        eprintln!("xa-harness: stdin read error: {}", e);
                        shared.handle_eof();
                        break;
                    }
                }
            }
        });
    }

    pub fn send_complete(&self, outcome: &SessionOutcome) -> Result<(), HarnessError> {
        self.shared
            .write_line(&json!({"type": "session.complete", "outcome": outcome}))
    }

    pub fn send_error(&self, err: &HarnessError) -> Result<(), HarnessError> {
        self.shared
            .write_line(&json!({"type": "session.error", "error": err.to_json_value()}))
    }
}

impl RuntimeBridge for StdioBridge {
    fn invoke(&self, action: &str, params: Value) -> Result<Value, HarnessError> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, rx) = mpsc::channel();
        self.shared.pending_rpc.lock().unwrap().insert(id, tx);
        let send_result = self.shared.write_line(&json!({
            "type": "rpc.call",
            "id": id,
            "action": action,
            "params": params
        }));
        if let Err(err) = send_result {
            self.shared.pending_rpc.lock().unwrap().remove(&id);
            return Err(err);
        }
        rx.recv()
            .unwrap_or_else(|_| Err(HarnessError::new("rpc.closed", "rpc response channel closed")))
    }

    fn emit_event(&self, kind: &str, data: Value) {
        self.shared.emit_event(kind, data);
    }

    fn drain_control(&self) -> Vec<ControlMessage> {
        let mut queue = self.shared.control_queue.lock().unwrap();
        queue.drain(..).collect()
    }

    fn is_cancelled(&self) -> bool {
        self.shared.cancelled.load(Ordering::Acquire)
    }

    fn wait_if_paused(&self) -> bool {
        if self.is_cancelled() {
            return false;
        }
        let mut paused = self.shared.pause.0.lock().unwrap();
        while *paused {
            if self.is_cancelled() {
                return false;
            }
            paused = self.shared.pause.1.wait(paused).unwrap();
        }
        !self.is_cancelled()
    }

    fn wait_approval(&self, request_id: &str, payload: Value) -> Option<ControlMessage> {
        if !self.interactive() || self.is_cancelled() {
            return None;
        }
        let (tx, rx) = mpsc::channel();
        self.shared
            .pending_approvals
            .lock()
            .unwrap()
            .insert(request_id.to_string(), tx);
        self.emit_event("agent.approval_request", payload);
        let response = loop {
            if self.is_cancelled() {
                break None;
            }
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(msg) => break Some(msg),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break None,
            }
        };
        self.shared
            .pending_approvals
            .lock()
            .unwrap()
            .remove(request_id);
        match &response {
            Some(ControlMessage::ApprovalResponse {
                decision,
                scope,
                choice,
                ..
            }) => self.emit_event(
                "agent.approval_resolved",
                json!({
                    "request_id": request_id,
                    "decision": decision,
                    "scope": scope,
                    "choice": choice
                }),
            ),
            None => self.emit_event(
                "agent.approval_resolved",
                json!({"request_id": request_id, "decision": "deny", "cancelled": true}),
            ),
            _ => {}
        }
        response
    }

    fn interactive(&self) -> bool {
        self.interactive.load(Ordering::Acquire)
    }
}

pub fn serve() -> Result<(), HarnessError> {
    let mut bridge = StdioBridge::new();
    let init = match bridge.read_init() {
        Ok(init) => init,
        Err(e) => {
            let _ = bridge.send_error(&e);
            return Ok(());
        }
    };
    let config = SessionConfig::from_init(init);
    bridge.start_reader(config.interactive);
    let client = HttpLlmClient::new();
    let result = {
        let engine = AgentEngine::new(config, &bridge, &client);
        engine.run()
    };
    match result {
        Ok(outcome) => {
            bridge.send_complete(&outcome)?;
        }
        Err(e) => {
            bridge.send_error(&e)?;
        }
    }
    Ok(())
}

struct CliBridgeState {
    transcript: File,
    rpc_seq: u64,
    event_seq: u64,
}

pub struct CliRuntimeBridge {
    repo_root: PathBuf,
    python: PathBuf,
    ws_root: PathBuf,
    session_dir: PathBuf,
    state: Mutex<CliBridgeState>,
    run_lock: Mutex<()>,
}

fn python_for_repo(repo_root: &Path) -> PathBuf {
    if let Ok(py) = std::env::var("XA_PYTHON") {
        if !py.trim().is_empty() {
            return PathBuf::from(py);
        }
    }
    let venv = repo_root.join(".venv").join("Scripts").join("python.exe");
    if venv.is_file() {
        return venv;
    }
    let venv_unix = repo_root.join(".venv").join("bin").join("python");
    if venv_unix.is_file() {
        return venv_unix;
    }
    PathBuf::from("python")
}

impl CliRuntimeBridge {
    pub fn new(repo_root: &Path, ws_root: &Path, session_id: &str) -> Result<Self, HarnessError> {
        Self::with_resume(repo_root, ws_root, session_id, false)
    }

    pub fn with_resume(
        repo_root: &Path,
        ws_root: &Path,
        session_id: &str,
        resume: bool,
    ) -> Result<Self, HarnessError> {
        let session_dir_rel = format!(
            "artifacts/harness/{}",
            safe_name(session_id)
        );
        let session_dir = ws_root.join(&session_dir_rel);
        fs::create_dir_all(&session_dir).map_err(HarnessError::from)?;
        let transcript_path = session_dir.join("transcript.jsonl");
        let mut event_seq = 0u64;
        if resume && transcript_path.is_file() {
            if let Ok(text) = fs::read_to_string(&transcript_path) {
                event_seq = text
                    .lines()
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .filter_map(|value| value.get("seq").and_then(|v| v.as_u64()))
                    .max()
                    .unwrap_or(0);
            }
        }
        let transcript = if resume {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&transcript_path)
                .map_err(HarnessError::from)?
        } else {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&transcript_path)
                .map_err(HarnessError::from)?
        };
        Ok(Self {
            repo_root: repo_root.to_path_buf(),
            python: python_for_repo(repo_root),
            ws_root: ws_root.to_path_buf(),
            session_dir,
            state: Mutex::new(CliBridgeState {
                transcript,
                rpc_seq: 0,
                event_seq,
            }),
            run_lock: Mutex::new(()),
        })
    }

    pub fn session_dir(&self) -> &Path {
        &self.session_dir
    }

    fn write_params_file(&self, params: &Value) -> Result<Option<PathBuf>, HarnessError> {
        let is_empty = params
            .as_object()
            .map(|o| o.is_empty())
            .unwrap_or(params.is_null());
        if is_empty {
            return Ok(None);
        }
        let seq = {
            let mut state = self.state.lock().unwrap();
            state.rpc_seq += 1;
            state.rpc_seq
        };
        let path = self
            .session_dir
            .join(format!("rpc-params-{:04}.json", seq));
        fs::write(&path, serde_json::to_string_pretty(params)?).map_err(HarnessError::from)?;
        Ok(Some(path))
    }

    fn run_xa(&self, args: Vec<String>) -> Result<Value, HarnessError> {
        let repo_src = self.repo_root.join("src");
        let mut cmd = Command::new(&self.python);
        cmd.arg("-m").arg("xenoanalyzer.cli");
        cmd.args(&args);
        cmd.current_dir(&self.repo_root);
        let existing = std::env::var("PYTHONPATH").unwrap_or_default();
        let pythonpath = if existing.is_empty() {
            repo_src.to_string_lossy().to_string()
        } else {
            format!("{};{}", repo_src.to_string_lossy(), existing)
        };
        cmd.env("PYTHONPATH", pythonpath);
        let output = cmd.output().map_err(|e| {
            HarnessError::new(
                "cli.spawn",
                format!("cannot spawn {}: {}", self.python.display(), e),
            )
        })?;
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        let trimmed = stdout.trim();
        if trimmed.is_empty() {
            return Err(HarnessError::new(
                "cli.failed",
                format!(
                    "xa {} exited {} with empty stdout; stderr: {}",
                    args.join(" "),
                    output.status.code().unwrap_or(-1),
                    stderr.lines().rev().take(20).collect::<Vec<_>>().join("\n")
                ),
            ));
        }
        let value: Value = serde_json::from_str(trimmed).map_err(|e| {
            HarnessError::new(
                "cli.failed",
                format!(
                    "xa {} wrote non-JSON stdout: {} (stderr: {})",
                    args.join(" "),
                    e,
                    stderr.lines().rev().take(10).collect::<Vec<_>>().join("\n")
                ),
            )
        })?;
        Ok(value)
    }
}

impl RuntimeBridge for CliRuntimeBridge {
    fn invoke(&self, action: &str, params: Value) -> Result<Value, HarnessError> {
        let _run_guard = self.run_lock.lock().unwrap();
        let ws = self.ws_root.to_string_lossy().to_string();
        match action {
            "stage.run" => {
                let stage = params
                    .get("stage")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if stage.is_empty() {
                    return Err(HarnessError::new("bad-param", "stage.run requires stage"));
                }
                let mut args = vec![
                    "stage".to_string(),
                    stage,
                    "--ws".to_string(),
                    ws,
                    "--json".to_string(),
                ];
                if params
                    .get("allow_host_exec")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    args.push("--allow-host-exec".to_string());
                }
                let stage_params = params.get("params").cloned().unwrap_or_else(|| json!({}));
                let mut merged = stage_params.as_object().cloned().unwrap_or_default();
                if let Some(profile) = params.get("profile").and_then(|v| v.as_str()) {
                    merged.insert("profile".into(), json!(profile));
                }
                if let Some(verify) = params.get("verify").and_then(|v| v.as_bool()) {
                    merged.insert("verify".into(), json!(verify));
                }
                if let Some(baseline) = params.get("baseline") {
                    merged.insert("baseline".into(), baseline.clone());
                }
                let file = self.write_params_file(&Value::Object(merged))?;
                if let Some(path) = &file {
                    args.push("--params-file".to_string());
                    args.push(path.to_string_lossy().to_string());
                }
                let result = self.run_xa(args);
                if let Some(path) = file {
                    let _ = fs::remove_file(path);
                }
                result
            }
            "query" => {
                let domain = params
                    .get("domain")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let op = params
                    .get("op")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if domain.is_empty() || op.is_empty() {
                    return Err(HarnessError::new(
                        "bad-param",
                        "query requires domain and op",
                    ));
                }
                let mut args = vec![
                    "query".to_string(),
                    domain,
                    op,
                    "--ws".to_string(),
                    ws,
                    "--json".to_string(),
                ];
                let qparams = params.get("params").cloned().unwrap_or_else(|| json!({}));
                let file = self.write_params_file(&qparams)?;
                if let Some(path) = &file {
                    args.push("--params-file".to_string());
                    args.push(path.to_string_lossy().to_string());
                }
                let result = self.run_xa(args);
                if let Some(path) = file {
                    let _ = fs::remove_file(path);
                }
                result
            }
            "workspace.status" => self.run_xa(vec![
                "status".into(),
                "--ws".into(),
                ws,
                "--json".into(),
            ]),
            "workspace.route" => {
                self.run_xa(vec!["route".into(), "--ws".into(), ws, "--json".into()])
            }
            "report.build" => {
                self.run_xa(vec!["report".into(), "--ws".into(), ws, "--json".into()])
            }
            "skill.load" => {
                let mut args = vec!["skill".to_string(), "--json".to_string()];
                if let Some(route) = params.get("route").and_then(|v| v.as_str()) {
                    args.push("--route".into());
                    args.push(route.into());
                }
                if let Some(stage) = params.get("stage").and_then(|v| v.as_str()) {
                    args.push("--stage".into());
                    args.push(stage.into());
                }
                if let Some(stopped_at) = params.get("stopped_at").and_then(|v| v.as_str()) {
                    args.push("--stopped-at".into());
                    args.push(stopped_at.into());
                }
                if params
                    .get("include_entry")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    args.push("--entry".into());
                }
                self.run_xa(args)
            }
            other => Err(HarnessError::new(
                "action.unknown",
                format!("unsupported standalone action: {}", other),
            )),
        }
    }

    fn emit_event(&self, kind: &str, data: Value) {
        let mut state = self.state.lock().unwrap();
        state.event_seq += 1;
        let event = json!({
            "seq": state.event_seq,
            "ts": now_iso(),
            "kind": kind,
            "data": data
        });
        if let Ok(line) = serde_json::to_string(&event) {
            let _ = writeln!(state.transcript, "{}", line);
            let _ = state.transcript.flush();
        }
    }
}

pub fn write_standalone_summary(
    bridge: &CliRuntimeBridge,
    session_id: &str,
    outcome: &SessionOutcome,
) -> Result<(), HarnessError> {
    let exit_code = if outcome.failed { 1 } else { 0 };
    let summary = json!({
        "session_id": session_id,
        "driver": "agent",
        "profile": "auto",
        "stages_run": outcome.stages_run,
        "stopped_at": outcome.stopped_at,
        "note": outcome.note,
        "failed": outcome.failed,
        "exit_code": exit_code,
        "report": "reports/report.md",
        "analysis_report": outcome.analysis_report,
        "notebook": outcome.notebook,
        "transcript": format!("artifacts/harness/{}/transcript.jsonl", safe_name(session_id)),
        "extra": outcome.extra
    });
    write_json_atomic(&bridge.session_dir().join("summary.json"), &summary)
}

pub fn run_cli_session(init: SessionInit) -> Result<SessionOutcome, HarnessError> {
    let config = SessionConfig::from_init(init);
    let session_id = config.session_id.clone();
    let ws_root = config.ws_root.clone();
    let resume = config.resume;
    let repo_root = config
        .repo_root
        .clone()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let bridge = CliRuntimeBridge::with_resume(&repo_root, &ws_root, &session_id, resume)?;
    let client = HttpLlmClient::new();
    let outcome = {
        let engine = AgentEngine::new(config, &bridge, &client);
        engine.run()?
    };
    write_standalone_summary(&bridge, &session_id, &outcome)?;
    Ok(outcome)
}

pub fn read_manifest_file(ws_root: &Path) -> Result<Value, HarnessError> {
    let path = ws_root.join("manifest.json");
    let text = fs::read_to_string(&path).map_err(|e| {
        HarnessError::new(
            "workspace.missing",
            format!("not a workspace (no readable manifest.json): {} ({})", path.display(), e),
        )
    })?;
    serde_json::from_str(&text).map_err(HarnessError::from)
}

#[allow(dead_code)]
fn _read_to_end(mut r: impl Read) -> String {
    let mut s = String::new();
    let _ = r.read_to_string(&mut s);
    s
}
