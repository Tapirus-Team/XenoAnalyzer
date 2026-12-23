use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct MockLlmServer {
    addr: String,
    requests: Arc<Mutex<Vec<Value>>>,
    arrived: Arc<AtomicUsize>,
}

fn read_http_request(stream: &mut std::net::TcpStream) -> Option<String> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_end = None;
    loop {
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos);
            break;
        }
    }
    let pos = header_end?;
    let head = String::from_utf8_lossy(&raw[..pos]).to_string();
    let mut content_len = 0usize;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = raw[pos + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    Some(String::from_utf8_lossy(&body).to_string())
}

impl MockLlmServer {
    fn spawn<F>(max_requests: usize, handler: F) -> Self
    where
        F: Fn(usize, &Value) -> Value + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let arrived = Arc::new(AtomicUsize::new(0));
        let req_clone = requests.clone();
        let arrived_clone = arrived.clone();
        thread::spawn(move || {
            for index in 0..max_requests {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let Some(body_str) = read_http_request(&mut stream) else {
                    continue;
                };
                let parsed: Value = serde_json::from_str(&body_str).unwrap_or(Value::Null);
                req_clone.lock().unwrap().push(parsed.clone());
                arrived_clone.fetch_add(1, Ordering::SeqCst);
                let response_value = handler(index, &parsed);
                let body = serde_json::to_string(&response_value).unwrap_or_else(|_| "{}".into());
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        Self {
            addr,
            requests,
            arrived,
        }
    }
}

fn openai_tool_call(id: &str, name: &str, args: Value) -> Value {
    json!({
        "id": id,
        "type": "function",
        "function": {
            "name": name,
            "arguments": serde_json::to_string(&args).unwrap()
        }
    })
}

fn openai_reply(text: &str, tool_calls: Vec<Value>) -> Value {
    let finish = if tool_calls.is_empty() { "stop" } else { "tool_calls" };
    json!({
        "model": "mock-openai",
        "choices": [{
            "message": {
                "role": "assistant",
                "content": text,
                "tool_calls": tool_calls
            },
            "finish_reason": finish
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5}
    })
}

fn temp_ws(tag: &str, manifest: Value) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "xa_harness_hitl_{}_{}",
        tag,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("artifacts")).unwrap();
    fs::create_dir_all(dir.join("reports")).unwrap();
    fs::write(dir.join("artifacts/evidence.json"), "{\"proof\":true}").unwrap();
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    dir
}

fn base_manifest() -> Value {
    json!({
        "sample": {"original_name": "demo.exe", "sha256": "abc", "format": "PE", "arch": "x64", "size": 10},
        "stages": [{"id": "triage", "status": "ok", "data": {"recommended_route": "native-x64"}, "summary": "triage", "verification": {"gate": "triage", "result": "pass"}}]
    })
}

struct HarnessProc {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: mpsc::Receiver<String>,
    stderr: Arc<Mutex<String>>,
}

impl HarnessProc {
    fn spawn(server: &MockLlmServer, init: &Value) -> Self {
        let exe = env!("CARGO_BIN_EXE_xa-harness");
        let mut cmd = Command::new(exe);
        cmd.arg("serve");
        for (key, _) in std::env::vars() {
            if key.starts_with("XA_LLM_ROLE_") || key == "XA_ALLOW_DECODE_SCRIPT" {
                cmd.env_remove(key);
            }
        }
        cmd.env("XA_LLM_PROVIDER", "openai")
            .env("XA_LLM_MODEL", "mock-openai")
            .env("XA_LLM_BASE_URL", format!("http://{}/v1", server.addr))
            .env("XA_LLM_API_KEY", "sk-test")
            .env("XA_LLM_TIMEOUT_SEC", "5")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn xa-harness serve");
        let mut stdin = child.stdin.take().unwrap();
        let init_line = serde_json::to_string(init).unwrap();
        writeln!(stdin, "{}", init_line).unwrap();
        stdin.flush().unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = Arc::new(Mutex::new(String::new()));
        let stderr_clone = stderr.clone();
        if let Some(mut err) = child.stderr.take() {
            let _ = thread::spawn(move || {
                let mut buf = String::new();
                let _ = err.read_to_string(&mut buf);
                *stderr_clone.lock().unwrap() = buf;
            });
        }
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                match line {
                    Ok(line) => {
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            child,
            stdin: Some(stdin),
            lines: rx,
            stderr,
        }
    }

    fn send(&mut self, value: &Value) -> bool {
        let Some(stdin) = self.stdin.as_mut() else {
            return false;
        };
        if writeln!(stdin, "{}", serde_json::to_string(value).unwrap()).is_err() {
            return false;
        }
        stdin.flush().is_ok()
    }

    fn stderr_text(&self) -> String {
        self.stderr.lock().unwrap().clone()
    }

    fn finish(&mut self) -> i32 {
        self.stdin.take();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                return status.code().unwrap_or(-1);
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                return -999;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

fn handle_rpc(proc: &mut HarnessProc, msg: &Value) -> bool {
    if msg.get("type").and_then(|v| v.as_str()) != Some("rpc.call") {
        return false;
    }
    let id = msg.get("id").cloned().unwrap_or(Value::Null);
    let action = msg.get("action").and_then(|v| v.as_str()).unwrap_or("");
    let result = match action {
        "stage.run" => {
            let stage = msg
                .pointer("/params/stage")
                .cloned()
                .unwrap_or(json!("stage"));
            json!({"ok": true, "stage": stage, "status": "ok"})
        }
        "report.build" => json!({"ok": true, "path": "reports/report.md"}),
        _ => json!({"ok": true}),
    };
    proc.send(&json!({
        "type": "rpc.result",
        "id": id,
        "ok": true,
        "result": result
    }));
    true
}

#[test]
fn stdio_needs_human_approval_selects_native_and_completes() {
    let manifest = json!({
        "sample": {"original_name": "demo.exe", "sha256": "abc", "format": "PE", "arch": "x64", "size": 10},
        "stages": [{
            "id": "triage",
            "status": "ok",
            "data": {"recommended_route": "needs_human", "route_note": "two protectors"},
            "summary": "triage done",
            "verification": {"gate": "triage", "result": "pass"}
        }],
        "next_note": "two protectors"
    });
    let ws = temp_ws("needs", manifest.clone());
    let server = MockLlmServer::spawn(1, |_index, _body| openai_reply("done", vec![]));
    let init = json!({
        "type": "session.init",
        "ws_root": ws.to_string_lossy(),
        "session_id": "hitl-needs",
        "policy": {"allow_host_exec": false, "allow_decode_script": false, "max_steps": 10},
        "driver_options": {
            "goal": "test needs_human",
            "mode": "crew",
            "profile": "auto",
            "bootstrap": true,
            "verify_findings": false,
            "interactive": true
        },
        "manifest": manifest
    });
    let mut proc = HarnessProc::spawn(&server, &init);
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut approval_sent = false;
    let mut events: Vec<Value> = Vec::new();
    let mut outcome: Option<Value> = None;
    while outcome.is_none() {
        if Instant::now() >= deadline {
            panic!("timed out waiting for session.complete; stderr={}", proc.stderr_text());
        }
        match proc.lines.recv_timeout(Duration::from_millis(50)) {
            Ok(line) => {
                let msg: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
                match msg.get("type").and_then(|v| v.as_str()) {
                    Some("event") => {
                        let kind = msg.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                        if kind == "agent.approval_request"
                            && msg.pointer("/data/kind").and_then(|v| v.as_str())
                                == Some("needs_human")
                            && !approval_sent
                        {
                            let request_id = msg
                                .pointer("/data/request_id")
                                .cloned()
                                .unwrap_or(json!("needs-human"));
                            proc.send(&json!({
                                "type": "control.approval",
                                "request_id": request_id,
                                "decision": "allow",
                                "scope": "once",
                                "choice": "native"
                            }));
                            approval_sent = true;
                        }
                        events.push(msg);
                    }
                    Some("rpc.call") => {
                        handle_rpc(&mut proc, &msg);
                    }
                    Some("session.complete") => {
                        outcome = Some(msg.get("outcome").cloned().unwrap_or(Value::Null));
                    }
                    Some("session.error") => {
                        panic!("session.error: {} stderr={}", msg, proc.stderr_text());
                    }
                    _ => {}
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("stdout closed before session.complete; stderr={}", proc.stderr_text())
            }
        }
    }
    let code = proc.finish();
    assert_eq!(code, 0, "stderr={}", proc.stderr_text());
    assert!(approval_sent, "needs_human approval was not requested");
    let outcome = outcome.unwrap();
    assert_eq!(outcome["stopped_at"], Value::Null);
    assert_eq!(outcome["extra"]["route"], "native");
    let stages = outcome["stages_run"].as_array().unwrap();
    for stage in ["decompile:open", "strings", "capabilities", "report"] {
        assert!(
            stages.iter().any(|v| v.as_str() == Some(stage)),
            "missing stage {} in {:?}",
            stage,
            stages
        );
    }
    assert!(events.iter().any(|e| {
        e["kind"] == "agent.approval_request" && e["data"]["kind"] == "needs_human"
    }));
    assert!(events.iter().any(|e| {
        e["kind"] == "agent.approval_resolved"
            && e["data"]["choice"] == "native"
            && e["data"]["decision"] == "allow"
    }));
    assert_eq!(server.arrived.load(Ordering::SeqCst), 1);
    assert_eq!(server.requests.lock().unwrap().len(), 1);
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn stdio_decode_approval_pause_resume_steer_and_cancel() {
    let manifest = base_manifest();
    let ws = temp_ws("controls", manifest.clone());
    let (req2_go_tx, req2_go_rx) = mpsc::channel::<()>();
    let (req3_go_tx, req3_go_rx) = mpsc::channel::<()>();
    let server = MockLlmServer::spawn(3, move |index, _body| match index {
        0 => openai_reply(
            "",
            vec![openai_tool_call(
                "d1",
                "decode_bytes",
                json!({"input_hex": "6869", "ops": [{"op": "sha256"}]}),
            )],
        ),
        1 => {
            let _ = req2_go_rx.recv_timeout(Duration::from_secs(10));
            openai_reply(
                "",
                vec![openai_tool_call(
                    "r1",
                    "read_artifact",
                    json!({"path": "artifacts/evidence.json", "limit": 100}),
                )],
            )
        }
        2 => {
            let _ = req3_go_rx.recv_timeout(Duration::from_secs(10));
            openai_reply(
                "",
                vec![openai_tool_call(
                    "r2",
                    "read_artifact",
                    json!({"path": "artifacts/evidence.json", "limit": 100}),
                )],
            )
        }
        _ => openai_reply("unexpected", vec![]),
    });
    let init = json!({
        "type": "session.init",
        "ws_root": ws.to_string_lossy(),
        "session_id": "hitl-controls",
        "policy": {"allow_host_exec": false, "allow_decode_script": false, "max_steps": 10},
        "driver_options": {
            "goal": "test hitl controls",
            "mode": "solo",
            "profile": "auto",
            "bootstrap": false,
            "verify_findings": false,
            "interactive": true
        },
        "manifest": manifest
    });
    let mut proc = HarnessProc::spawn(&server, &init);
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut approval_sent = false;
    let mut pause_sent = false;
    let mut paused_seen = false;
    let mut req2_released = false;
    let mut resume_sent = false;
    let mut cancel_sent = false;
    let mut events: Vec<Value> = Vec::new();
    let mut outcome: Option<Value> = None;
    while outcome.is_none() {
        if Instant::now() >= deadline {
            panic!("timed out waiting for session.complete; stderr={}", proc.stderr_text());
        }
        let arrived = server.arrived.load(Ordering::SeqCst);
        if arrived >= 2 && !pause_sent {
            proc.send(&json!({"type": "control.pause"}));
            pause_sent = true;
        }
        if arrived >= 3 && req2_released && resume_sent && !cancel_sent {
            proc.send(&json!({
                "type": "control.cancel",
                "reason": "test cancel"
            }));
            cancel_sent = true;
            let _ = req3_go_tx.send(());
        }
        match proc.lines.recv_timeout(Duration::from_millis(30)) {
            Ok(line) => {
                let msg: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
                match msg.get("type").and_then(|v| v.as_str()) {
                    Some("event") => {
                        let kind = msg.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                        if kind == "agent.approval_request"
                            && msg.pointer("/data/kind").and_then(|v| v.as_str())
                                == Some("decode_bytes")
                            && !approval_sent
                        {
                            let request_id = msg
                                .pointer("/data/request_id")
                                .cloned()
                                .unwrap_or(json!("decode-d1"));
                            proc.send(&json!({
                                "type": "control.approval",
                                "request_id": request_id,
                                "decision": "allow",
                                "scope": "session"
                            }));
                            approval_sent = true;
                        }
                        if kind == "agent.control"
                            && msg.pointer("/data/action").and_then(|v| v.as_str())
                                == Some("paused")
                            && !paused_seen
                        {
                            paused_seen = true;
                            let _ = req2_go_tx.send(());
                            req2_released = true;
                            thread::sleep(Duration::from_millis(250));
                            proc.send(&json!({"type": "control.resume"}));
                            proc.send(&json!({
                                "type": "control.steer",
                                "text": "focus on config"
                            }));
                            resume_sent = true;
                        }
                        events.push(msg);
                    }
                    Some("rpc.call") => {
                        handle_rpc(&mut proc, &msg);
                    }
                    Some("session.complete") => {
                        outcome = Some(msg.get("outcome").cloned().unwrap_or(Value::Null));
                    }
                    Some("session.error") => {
                        panic!("session.error: {} stderr={}", msg, proc.stderr_text());
                    }
                    _ => {}
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("stdout closed before session.complete; stderr={}", proc.stderr_text())
            }
        }
    }
    let code = proc.finish();
    assert_eq!(code, 0, "stderr={}", proc.stderr_text());
    assert!(approval_sent);
    assert!(pause_sent && paused_seen);
    assert!(req2_released && resume_sent);
    assert!(cancel_sent);
    let outcome = outcome.unwrap();
    assert_eq!(outcome["stopped_at"], "user.cancelled");
    assert_eq!(outcome["failed"], false);
    assert!(outcome["stages_run"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "report"));
    assert!(events.iter().any(|e| {
        e["kind"] == "agent.approval_request" && e["data"]["kind"] == "decode_bytes"
    }));
    assert!(events.iter().any(|e| {
        e["kind"] == "agent.approval_resolved"
            && e["data"]["decision"] == "allow"
            && e["data"]["scope"] == "session"
    }));
    assert!(events.iter().any(|e| {
        e["kind"] == "agent.control" && e["data"]["action"] == "paused"
    }));
    assert!(events.iter().any(|e| {
        e["kind"] == "agent.control" && e["data"]["action"] == "resumed"
    }));
    assert!(events.iter().any(|e| {
        e["kind"] == "agent.control" && e["data"]["action"] == "cancelled"
    }));
    let tool_call_ids: Vec<&str> = events
        .iter()
        .filter(|e| e["kind"] == "agent.tool_call")
        .filter_map(|e| e["data"]["call_id"].as_str())
        .collect();
    assert!(tool_call_ids.contains(&"d1"));
    assert!(tool_call_ids.contains(&"r1"));
    assert!(!tool_call_ids.contains(&"r2"));
    let decode_result = events
        .iter()
        .find(|e| {
            e["kind"] == "agent.tool_result"
                && e["data"]["call_id"] == "d1"
        })
        .expect("decode tool result missing");
    assert_eq!(decode_result["data"]["ok"], true);
    let read_result = events
        .iter()
        .find(|e| {
            e["kind"] == "agent.tool_result"
                && e["data"]["call_id"] == "r1"
        })
        .expect("read_artifact tool result missing");
    assert_eq!(read_result["data"]["ok"], true);
    assert!(!events.iter().any(|e| {
        e["kind"] == "agent.tool_call" && e["data"]["call_id"] == "r2"
    }));
    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 3, "expected three LLM requests");
    let third_msgs = format!("{:?}", requests[2]["messages"]);
    assert!(
        third_msgs.contains("[HUMAN STEER]") && third_msgs.contains("focus on config"),
        "steer was not injected before third LLM call: {}",
        third_msgs
    );
    let _ = fs::remove_dir_all(&ws);
}
