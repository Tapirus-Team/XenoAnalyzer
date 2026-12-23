use crate::config::LlmProfile;
use crate::error::HarnessError;
use crate::ledger::{
    context_rel_path, conversation_archive_rel_path, conversation_rel_path,
    legacy_conversation_archive_rel_path, session_dir_rel,
};
use crate::llm::{LlmClient, Message};
use crate::sandbox::{
    ensure_under, now_iso, safe_name, write_bytes_atomic, write_json_atomic,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum BudgetMode {
    #[default]
    #[serde(rename = "soft_only")]
    SoftOnly,
    #[serde(rename = "soft_1.5x")]
    SoftWithCap15x,
    #[serde(rename = "hard")]
    Hard,
}

impl BudgetMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SoftOnly => "soft_only",
            Self::SoftWithCap15x => "soft_1.5x",
            Self::Hard => "hard",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetCheck {
    Ok,
    SoftNotice {
        dimension: &'static str,
        milestone: usize,
        summary: String,
    },
    HardStop(&'static str),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentBudget {
    pub max_steps: usize,
    pub max_tool_calls: usize,
    pub max_input_tokens: u64,
    pub max_output_tokens: u64,
    pub max_wall_sec: u64,
    pub tool_output_max_chars: usize,
    pub context_char_limit: usize,
    #[serde(default)]
    pub budget_mode: BudgetMode,
    #[serde(default)]
    pub auto_compact: bool,
}

impl Default for AgentBudget {
    fn default() -> Self {
        Self {
            max_steps: 24,
            max_tool_calls: 48,
            max_input_tokens: 240_000,
            max_output_tokens: 32_000,
            max_wall_sec: 600,
            tool_output_max_chars: 12_000,
            context_char_limit: 180_000,
            budget_mode: BudgetMode::SoftOnly,
            auto_compact: false,
        }
    }
}

impl AgentBudget {
    pub fn for_role(&self, max_steps: usize, max_tool_calls: usize) -> Self {
        Self {
            max_steps,
            max_tool_calls,
            ..self.clone()
        }
    }
}

#[derive(Debug, Clone)]
pub struct BudgetTracker {
    pub budget: AgentBudget,
    pub steps: usize,
    pub tool_calls: usize,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub soft_notices: usize,
    pub child_steps: usize,
    pub child_tool_calls: usize,
    pub child_input_tokens: u64,
    pub child_output_tokens: u64,
    soft_milestones: std::collections::HashMap<&'static str, usize>,
    started: Instant,
}

fn hard_reason(dim: &'static str) -> &'static str {
    match dim {
        "steps" => "budget.steps",
        "tool_calls" => "budget.tool_calls",
        "tokens" => "budget.tokens",
        _ => "budget.wall_clock",
    }
}

fn hard_cap_15x(limit: u64) -> u64 {
    limit.saturating_mul(3).div_ceil(2)
}

impl BudgetTracker {
    pub fn new(budget: AgentBudget) -> Self {
        Self {
            budget,
            steps: 0,
            tool_calls: 0,
            input_tokens: 0,
            output_tokens: 0,
            soft_notices: 0,
            child_steps: 0,
            child_tool_calls: 0,
            child_input_tokens: 0,
            child_output_tokens: 0,
            soft_milestones: std::collections::HashMap::new(),
            started: Instant::now(),
        }
    }

    pub fn add_step(&mut self) {
        self.steps += 1;
    }

    pub fn add_tool_call(&mut self) {
        self.tool_calls += 1;
    }

    pub fn add_usage(&mut self, input: u64, output: u64) {
        self.input_tokens += input;
        self.output_tokens += output;
    }

    pub fn elapsed_sec(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    fn evaluate_dim(
        &mut self,
        dim: &'static str,
        used: u64,
        limit: u64,
        summary: String,
    ) -> BudgetCheck {
        if limit == 0 {
            return BudgetCheck::Ok;
        }
        match self.budget.budget_mode {
            BudgetMode::Hard => {
                if used >= limit {
                    BudgetCheck::HardStop(hard_reason(dim))
                } else {
                    BudgetCheck::Ok
                }
            }
            BudgetMode::SoftWithCap15x => {
                if used >= hard_cap_15x(limit) {
                    return BudgetCheck::HardStop(hard_reason(dim));
                }
                if used >= limit {
                    let milestone =
                        ((used.saturating_mul(2)) / limit).saturating_sub(1).max(1) as usize;
                    let last = *self.soft_milestones.get(dim).unwrap_or(&0);
                    if milestone > last {
                        self.soft_milestones.insert(dim, milestone);
                        self.soft_notices += 1;
                        return BudgetCheck::SoftNotice {
                            dimension: dim,
                            milestone,
                            summary,
                        };
                    }
                }
                BudgetCheck::Ok
            }
            BudgetMode::SoftOnly => {
                if used >= limit {
                    let milestone =
                        ((used.saturating_mul(2)) / limit).saturating_sub(1).max(1) as usize;
                    let last = *self.soft_milestones.get(dim).unwrap_or(&0);
                    if milestone > last {
                        self.soft_milestones.insert(dim, milestone);
                        self.soft_notices += 1;
                        return BudgetCheck::SoftNotice {
                            dimension: dim,
                            milestone,
                            summary,
                        };
                    }
                }
                BudgetCheck::Ok
            }
        }
    }

    pub fn evaluate(&mut self) -> BudgetCheck {
        let elapsed = self.started.elapsed().as_secs();
        let c = self.evaluate_dim(
            "steps",
            self.steps as u64,
            self.budget.max_steps as u64,
            format!("steps {}/{}", self.steps, self.budget.max_steps),
        );
        if !matches!(c, BudgetCheck::Ok) {
            return c;
        }
        let c = self.evaluate_dim(
            "tool_calls",
            self.tool_calls as u64,
            self.budget.max_tool_calls as u64,
            format!("tool_calls {}/{}", self.tool_calls, self.budget.max_tool_calls),
        );
        if !matches!(c, BudgetCheck::Ok) {
            return c;
        }
        let c = self.evaluate_dim(
            "tokens",
            self.input_tokens,
            self.budget.max_input_tokens,
            format!(
                "input_tokens {}/{}",
                self.input_tokens, self.budget.max_input_tokens
            ),
        );
        if !matches!(c, BudgetCheck::Ok) {
            return c;
        }
        let c = self.evaluate_dim(
            "tokens",
            self.output_tokens,
            self.budget.max_output_tokens,
            format!(
                "output_tokens {}/{}",
                self.output_tokens, self.budget.max_output_tokens
            ),
        );
        if !matches!(c, BudgetCheck::Ok) {
            return c;
        }
        self.evaluate_dim(
            "wall_clock",
            elapsed,
            self.budget.max_wall_sec,
            format!("wall_clock {}s/{}s", elapsed, self.budget.max_wall_sec),
        )
    }

    pub fn check(&self) -> Option<&'static str> {
        let elapsed = self.started.elapsed().as_secs();
        let hard_limit = |limit: u64| match self.budget.budget_mode {
            BudgetMode::SoftOnly => None,
            BudgetMode::Hard => Some(limit),
            BudgetMode::SoftWithCap15x => Some(hard_cap_15x(limit)),
        };
        if self.budget.max_steps > 0 {
            if let Some(limit) = hard_limit(self.budget.max_steps as u64) {
                if self.steps as u64 >= limit {
                    return Some("budget.steps");
                }
            }
        }
        if self.budget.max_tool_calls > 0 {
            if let Some(limit) = hard_limit(self.budget.max_tool_calls as u64) {
                if self.tool_calls as u64 >= limit {
                    return Some("budget.tool_calls");
                }
            }
        }
        if self.budget.max_input_tokens > 0 {
            if let Some(limit) = hard_limit(self.budget.max_input_tokens) {
                if self.input_tokens >= limit {
                    return Some("budget.tokens");
                }
            }
        }
        if self.budget.max_output_tokens > 0 {
            if let Some(limit) = hard_limit(self.budget.max_output_tokens) {
                if self.output_tokens >= limit {
                    return Some("budget.tokens");
                }
            }
        }
        if self.budget.max_wall_sec > 0 {
            if let Some(limit) = hard_limit(self.budget.max_wall_sec) {
                if elapsed >= limit {
                    return Some("budget.wall_clock");
                }
            }
        }
        None
    }

    pub fn any_soft_exceeded(&self) -> bool {
        let elapsed = self.started.elapsed().as_secs();
        (self.budget.max_steps > 0 && self.steps >= self.budget.max_steps)
            || (self.budget.max_tool_calls > 0 && self.tool_calls >= self.budget.max_tool_calls)
            || (self.budget.max_input_tokens > 0
                && self.input_tokens >= self.budget.max_input_tokens)
            || (self.budget.max_output_tokens > 0
                && self.output_tokens >= self.budget.max_output_tokens)
            || (self.budget.max_wall_sec > 0 && elapsed >= self.budget.max_wall_sec)
    }

    pub fn status_line(&self, context_chars: usize) -> String {
        let soft_tag = if self.any_soft_exceeded() {
            " | soft_budget: exceeded (wrap up when ready)"
        } else {
            ""
        };
        format!(
            "[harness] turn {} | context {}/{} chars (~{} tok) | tools {} | total in {} out {} | {}s elapsed{}",
            self.steps,
            context_chars,
            self.budget.context_char_limit,
            context_chars / 4,
            self.tool_calls,
            self.input_tokens,
            self.output_tokens,
            self.elapsed_sec(),
            soft_tag
        )
    }

    pub fn child_budget(&self, role_budget: &AgentBudget) -> AgentBudget {
        let mut b = role_budget.clone();
        b.budget_mode = if self.budget.budget_mode == BudgetMode::Hard {
            BudgetMode::Hard
        } else {
            BudgetMode::SoftWithCap15x
        };
        if self.budget.budget_mode == BudgetMode::Hard {
            let elapsed = self.started.elapsed().as_secs();
            if self.budget.max_wall_sec > 0 {
                b.max_wall_sec = self.budget.max_wall_sec.saturating_sub(elapsed).max(1);
            }
            if self.budget.max_input_tokens > 0 {
                b.max_input_tokens = b.max_input_tokens.min(
                    self.budget
                        .max_input_tokens
                        .saturating_sub(self.input_tokens)
                        .max(1),
                );
            }
            if self.budget.max_output_tokens > 0 {
                b.max_output_tokens = b.max_output_tokens.min(
                    self.budget
                        .max_output_tokens
                        .saturating_sub(self.output_tokens)
                        .max(1),
                );
            }
        }
        b
    }

    pub fn merge_usage(&mut self, child: &BudgetTracker) {
        self.child_steps += child.steps;
        self.child_tool_calls += child.tool_calls;
        self.child_input_tokens += child.input_tokens;
        self.child_output_tokens += child.output_tokens;
    }
}

pub fn spill_if_large(
    ws_root: &std::path::Path,
    session_id: &str,
    seq: usize,
    tool_name: &str,
    output: &Value,
    max_chars: usize,
) -> Result<Value, HarnessError> {
    let text = serde_json::to_string(output)?;
    if text.chars().count() <= max_chars {
        return Ok(output.clone());
    }
    let file_name = format!("{:04}-{}.json", seq, safe_name(tool_name));
    let rel = format!("{}/spills/{}", session_dir_rel(session_id), file_name);
    let path = ensure_under(ws_root, &rel)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(HarnessError::from)?;
    }
    fs::write(&path, &text).map_err(HarnessError::from)?;
    let chars: Vec<char> = text.chars().collect();
    let head_len = chars.len().min(1000);
    let tail_start = chars.len().saturating_sub(1000);
    let preview_head: String = chars[..head_len].iter().collect();
    let preview_tail: String = chars[tail_start..].iter().collect();
    let ok = output.get("ok").cloned().unwrap_or(json!(true));
    Ok(json!({
        "ok": ok,
        "truncated": true,
        "total_chars": chars.len(),
        "spill": rel,
        "preview_head": preview_head,
        "preview_tail": preview_tail,
        "hint": format!("full output saved to {}; inspect with read_artifact(path, offset, limit) or cite kind=spill", rel)
    }))
}

fn message_chars(msg: &Message) -> usize {
    match msg {
        Message::User(s) => s.chars().count(),
        Message::Assistant { content, tool_calls } => {
            content.chars().count()
                + tool_calls
                    .iter()
                    .map(|c| c.name.chars().count() + c.raw_arguments.chars().count() + 64)
                    .sum::<usize>()
        }
        Message::Tool { name, content, .. } => name.chars().count() + content.chars().count() + 32,
    }
}

pub fn total_chars(messages: &[Message]) -> usize {
    messages.iter().map(message_chars).sum()
}

pub fn prune_tool_content(name: &str, content: &str) -> String {
    match serde_json::from_str::<Value>(content) {
        Ok(v) => {
            let keys: Vec<String> = v
                .as_object()
                .map(|o| o.keys().cloned().collect())
                .unwrap_or_default();
            let mut obj = serde_json::Map::new();
            obj.insert("pruned".into(), json!(true));
            obj.insert("tool".into(), json!(name));
            if let Some(ok) = v.get("ok") {
                obj.insert("ok".into(), ok.clone());
            }
            if let Some(spill) = v.get("spill") {
                obj.insert("spill".into(), spill.clone());
            }
            if v.get("truncated").is_some() {
                obj.insert("truncated".into(), json!(true));
            }
            obj.insert("keys".into(), json!(keys));
            Value::Object(obj).to_string()
        }
        Err(_) => json!({
            "pruned": true,
            "tool": name,
            "keys": [],
            "preview": content.chars().take(160).collect::<String>()
        })
        .to_string(),
    }
}

pub fn prune_messages(messages: &mut Vec<Message>, budget: &AgentBudget) -> usize {
    let limit = budget.context_char_limit;
    if total_chars(messages) * 100 <= limit * 65 {
        return 0;
    }
    let keep_recent = 8usize;
    let cutoff = messages.len().saturating_sub(keep_recent);
    let mut pruned = 0usize;
    for msg in messages.iter_mut().take(cutoff) {
        if let Message::Tool { name, content, .. } = msg {
            if content.chars().count() > 600 {
                *content = prune_tool_content(name, content);
                pruned += 1;
            }
        }
    }
    pruned
}

pub fn save_context_snapshot(
    ws_root: &std::path::Path,
    session_id: &str,
    agent_id: &str,
    messages: &[Message],
) -> Result<String, HarnessError> {
    let rel = context_rel_path(session_id);
    let path = ensure_under(ws_root, &rel)?;
    let payload = json!({
        "agent_id": agent_id,
        "total_messages": messages.len(),
        "total_chars": total_chars(messages),
        "messages": messages
    });
    write_json_atomic(&path, &payload)?;
    Ok(rel)
}

pub fn save_conversation_snapshot(
    ws_root: &std::path::Path,
    session_id: &str,
    agent_id: &str,
    messages: &[Message],
) -> Result<String, HarnessError> {
    let rel = conversation_rel_path(session_id);
    let path = ensure_under(ws_root, &rel)?;
    let payload = json!({
        "session_id": session_id,
        "agent_id": agent_id,
        "total_messages": messages.len(),
        "total_chars": total_chars(messages),
        "updated_at": now_iso(),
        "messages": messages
    });
    write_json_atomic(&path, &payload)?;
    Ok(rel)
}

fn parse_saved_messages(value: &Value) -> Result<Vec<Message>, HarnessError> {
    let raw = value
        .get("messages")
        .cloned()
        .unwrap_or_else(|| Value::Array(Vec::new()));
    serde_json::from_value::<Vec<Message>>(raw).map_err(|e| {
        HarnessError::new(
            "session.invalid",
            format!("saved conversation messages are invalid: {}", e),
        )
    })
}

const MAX_CONVERSATION_ARCHIVE_BYTES: u64 = 32 * 1024 * 1024;
const CONVERSATION_ARCHIVE_TARGET_BYTES: u64 = 24 * 1024 * 1024;

struct ConversationArchiveLock {
    _file: fs::File,
}

#[cfg(windows)]
fn try_open_conversation_lock(path: &std::path::Path) -> Result<Option<fs::File>, HarnessError> {
    use std::os::windows::fs::OpenOptionsExt;
    match fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .share_mode(0)
        .open(path)
    {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.raw_os_error() == Some(32) => Ok(None),
        Err(error) => Err(HarnessError::from(error)),
    }
}

#[cfg(unix)]
fn try_open_conversation_lock(path: &std::path::Path) -> Result<Option<fs::File>, HarnessError> {
    use std::os::unix::io::AsRawFd;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(path)
        .map_err(HarnessError::from)?;
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result == 0 {
        return Ok(Some(file));
    }
    let error = std::io::Error::last_os_error();
    let code = error.raw_os_error();
    if code == Some(libc::EWOULDBLOCK) || code == Some(libc::EAGAIN) {
        Ok(None)
    } else {
        Err(HarnessError::from(error))
    }
}

#[cfg(not(any(unix, windows)))]
fn try_open_conversation_lock(_path: &std::path::Path) -> Result<Option<fs::File>, HarnessError> {
    Err(HarnessError::new(
        "archive.lock_unsupported",
        "conversation archive file locking is unsupported on this platform",
    ))
}

fn try_acquire_conversation_archive_lock(
    archive_path: &std::path::Path,
) -> Result<Option<ConversationArchiveLock>, HarnessError> {
    let file_name = archive_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("conversation.full.jsonl");
    let lock_path = archive_path.with_file_name(format!(".{}.lock", file_name));
    Ok(try_open_conversation_lock(&lock_path)?.map(|file| ConversationArchiveLock { _file: file }))
}

fn acquire_conversation_archive_lock(
    archive_path: &std::path::Path,
) -> Result<ConversationArchiveLock, HarnessError> {
    let file_name = archive_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("conversation.full.jsonl");
    let lock_path = archive_path.with_file_name(format!(".{}.lock", file_name));
    let started = Instant::now();
    loop {
        if let Some(lock) = try_acquire_conversation_archive_lock(archive_path)? {
            return Ok(lock);
        }
        if started.elapsed() > Duration::from_secs(30) {
            return Err(HarnessError::new(
                "archive.lock_timeout",
                format!(
                    "timed out waiting for conversation archive lock: {}",
                    lock_path.display()
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn safe_utf8_prefix(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn fit_message_line(message: &Message, max_bytes: usize) -> Result<String, HarnessError> {
    let original = serde_json::to_string(message)?;
    if original.len() <= max_bytes {
        return Ok(original);
    }
    let original_len = original.len();
    let marker = format!(
        "[harness archive truncated: original {} bytes]",
        original_len
    );
    let mut content_budget = max_bytes.saturating_sub(marker.len() + 64);
    for _ in 0..6 {
        let fit_content = |content: &str| -> String {
            let prefix = safe_utf8_prefix(content, content_budget);
            let mut output = String::with_capacity(prefix.len() + marker.len() + 2);
            output.push_str(prefix);
            if !prefix.is_empty() && !prefix.ends_with('\n') {
                output.push('\n');
            }
            output.push_str(&marker);
            output
        };
        let candidate = match message {
            Message::User(content) => Message::User(fit_content(content)),
            Message::Assistant { content, tool_calls } => {
                let calls_len = serde_json::to_string(tool_calls)?.len();
                Message::Assistant {
                    content: fit_content(content),
                    tool_calls: if calls_len <= max_bytes / 2 {
                        tool_calls.clone()
                    } else {
                        Vec::new()
                    },
                }
            }
            Message::Tool {
                tool_call_id,
                name,
                content,
            } => Message::Tool {
                tool_call_id: safe_utf8_prefix(tool_call_id, 128).to_string(),
                name: safe_utf8_prefix(name, 128).to_string(),
                content: fit_content(content),
            },
        };
        let text = serde_json::to_string(&candidate)?;
        if text.len() <= max_bytes {
            return Ok(text);
        }
        let excess = text.len().saturating_sub(max_bytes);
        if content_budget <= excess + 64 {
            break;
        }
        content_budget -= excess + 32;
    }
    let fallback = match message {
        Message::User(_) => Message::User(marker.clone()),
        Message::Assistant { .. } => Message::Assistant {
            content: marker.clone(),
            tool_calls: Vec::new(),
        },
        Message::Tool { .. } => Message::Tool {
            tool_call_id: "truncated".into(),
            name: "truncated".into(),
            content: marker.clone(),
        },
    };
    let text = serde_json::to_string(&fallback)?;
    if text.len() <= max_bytes {
        return Ok(text);
    }
    let minimal = serde_json::to_string(&Message::User(String::new()))?;
    if minimal.len() <= max_bytes {
        return Ok(minimal);
    }
    Err(HarnessError::new(
        "archive.line_too_large",
        format!("conversation archive max_line_bytes {} is too small", max_bytes),
    ))
}

fn encode_conversation_jsonl(messages: &[Message]) -> Result<String, HarnessError> {
    let max_line_bytes = CONVERSATION_ARCHIVE_TARGET_BYTES as usize;
    let mut output = String::new();
    for message in messages {
        output.push_str(&fit_message_line(message, max_line_bytes)?);
        output.push('\n');
    }
    Ok(output)
}

fn trim_incomplete_jsonl_tail(path: &std::path::Path) -> Result<bool, HarnessError> {
    if !path.is_file() {
        return Ok(false);
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(HarnessError::from)?;
    let len = file.metadata().map_err(HarnessError::from)?.len();
    if len == 0 {
        return Ok(false);
    }
    let mut pos = len;
    let mut buf = [0u8; 8192];
    let mut last_newline: Option<u64> = None;
    while pos > 0 {
        let start = pos.saturating_sub(buf.len() as u64);
        let count = (pos - start) as usize;
        file.seek(SeekFrom::Start(start))
            .map_err(HarnessError::from)?;
        file.read_exact(&mut buf[..count])
            .map_err(HarnessError::from)?;
        if let Some(idx) = buf[..count].iter().rposition(|&b| b == b'\n') {
            last_newline = Some(start + idx as u64);
            break;
        }
        pos = start;
    }
    let new_len = match last_newline {
        Some(idx) => idx + 1,
        None => 0,
    };
    if new_len < len {
        file.set_len(new_len).map_err(HarnessError::from)?;
        return Ok(true);
    }
    Ok(false)
}

fn prune_conversation_archive_with_limits(
    path: &std::path::Path,
    max_bytes: u64,
    target_bytes: u64,
) -> Result<bool, HarnessError> {
    if !path.is_file() {
        return Ok(false);
    }
    let len = fs::metadata(path).map_err(HarnessError::from)?.len();
    if len <= max_bytes {
        return Ok(false);
    }
    let text = fs::read_to_string(path).map_err(HarnessError::from)?;
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let target = target_bytes as usize;
    let mut kept: Vec<String> = Vec::new();
    let mut kept_bytes = 0usize;
    for line in lines.iter().rev() {
        let candidate = if line.len() + 1 > target {
            match serde_json::from_str::<Message>(line) {
                Ok(message) => fit_message_line(&message, target)?,
                Err(_) => continue,
            }
        } else {
            line.to_string()
        };
        let line_bytes = candidate.len() + 1;
        if !kept.is_empty() && kept_bytes.saturating_add(line_bytes) > target {
            break;
        }
        kept_bytes = kept_bytes.saturating_add(line_bytes);
        kept.push(candidate);
    }
    kept.reverse();
    let mut output = String::with_capacity(kept_bytes);
    for line in kept {
        output.push_str(&line);
        output.push('\n');
    }
    write_bytes_atomic(path, output.as_bytes())?;
    Ok(true)
}

pub fn replace_conversation_archive(
    ws_root: &std::path::Path,
    session_id: &str,
    messages: &[Message],
) -> Result<String, HarnessError> {
    let rel = conversation_archive_rel_path(session_id);
    let path = ensure_under(ws_root, &rel)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(HarnessError::from)?;
    }
    let _lock = acquire_conversation_archive_lock(&path)?;
    let data = encode_conversation_jsonl(messages)?;
    write_bytes_atomic(&path, data.as_bytes())?;
    prune_conversation_archive_with_limits(
        &path,
        MAX_CONVERSATION_ARCHIVE_BYTES,
        CONVERSATION_ARCHIVE_TARGET_BYTES,
    )?;
    Ok(rel)
}

pub fn append_conversation_archive(
    ws_root: &std::path::Path,
    session_id: &str,
    messages: &[Message],
) -> Result<String, HarnessError> {
    let rel = conversation_archive_rel_path(session_id);
    let path = ensure_under(ws_root, &rel)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(HarnessError::from)?;
    }
    let _lock = acquire_conversation_archive_lock(&path)?;
    trim_incomplete_jsonl_tail(&path)?;
    let data = encode_conversation_jsonl(messages)?;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(HarnessError::from)?;
    file.write_all(data.as_bytes()).map_err(HarnessError::from)?;
    drop(file);
    prune_conversation_archive_with_limits(
        &path,
        MAX_CONVERSATION_ARCHIVE_BYTES,
        CONVERSATION_ARCHIVE_TARGET_BYTES,
    )?;
    Ok(rel)
}

pub fn ensure_conversation_archive_seeded(
    ws_root: &std::path::Path,
    session_id: &str,
    fallback: &[Message],
) -> Result<bool, HarnessError> {
    let archive_path = ensure_under(ws_root, &conversation_archive_rel_path(session_id))?;
    if archive_path.is_file() {
        return Ok(false);
    }
    let legacy_path =
        ensure_under(ws_root, &legacy_conversation_archive_rel_path(session_id))?;
    let seed = if legacy_path.is_file() {
        let text = fs::read_to_string(&legacy_path).map_err(HarnessError::from)?;
        let value: Value = serde_json::from_str(&text)?;
        parse_saved_messages(&value)?
    } else {
        fallback.to_vec()
    };
    if seed.is_empty() {
        return Ok(false);
    }
    replace_conversation_archive(ws_root, session_id, &seed)?;
    Ok(true)
}

pub fn load_conversation_snapshot(
    ws_root: &std::path::Path,
    session_id: &str,
) -> Result<Vec<Message>, HarnessError> {
    let path = ensure_under(ws_root, &conversation_rel_path(session_id))?;
    if path.is_file() {
        let text = fs::read_to_string(&path).map_err(HarnessError::from)?;
        let value: Value = serde_json::from_str(&text)?;
        return parse_saved_messages(&value);
    }
    let ctx_path = ensure_under(ws_root, &context_rel_path(session_id))?;
    if !ctx_path.is_file() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&ctx_path).map_err(HarnessError::from)?;
    let value: Value = serde_json::from_str(&text)?;
    let agent_id = value.get("agent_id").and_then(|v| v.as_str()).unwrap_or("");
    if matches!(agent_id, "freehand" | "orchestrator" | "solo") {
        return parse_saved_messages(&value);
    }
    Ok(Vec::new())
}

pub fn trim_messages_tail(
    mut messages: Vec<Message>,
    max_chars: usize,
) -> (Vec<Message>, usize, usize) {
    let total = total_chars(&messages);
    if total <= max_chars || messages.is_empty() {
        return (messages, 0, 0);
    }
    let len = messages.len();
    let mut suffix_chars = vec![0usize; len + 1];
    for index in (0..len).rev() {
        suffix_chars[index] =
            suffix_chars[index + 1].saturating_add(message_chars(&messages[index]));
    }
    let start = (0..len)
        .find(|&index| matches!(messages[index], Message::User(_)) && suffix_chars[index] <= max_chars)
        .or_else(|| (0..len).rev().find(|&index| matches!(messages[index], Message::User(_))))
        .unwrap_or(0);
    if start == 0 {
        return (messages, 0, 0);
    }
    let removed = start;
    let removed_chars = suffix_chars[0].saturating_sub(suffix_chars[start]);
    messages.drain(0..start);
    (messages, removed, removed_chars)
}

fn preview_chars(text: &str, max: usize) -> String {
    let mut out: String = text.chars().take(max).collect();
    if text.chars().count() > max {
        out.push('…');
    }
    out
}

pub fn inspect_context(messages: &[Message], context_path: &str, context_limit: usize) -> Value {
    let total = total_chars(messages);
    let entries: Vec<Value> = messages
        .iter()
        .enumerate()
        .map(|(idx, msg)| match msg {
            Message::User(s) => json!({
                "index": idx,
                "kind": "user",
                "chars": message_chars(msg),
                "preview": preview_chars(s, 120)
            }),
            Message::Assistant { content, tool_calls } => json!({
                "index": idx,
                "kind": "assistant",
                "chars": message_chars(msg),
                "tool_calls": tool_calls.iter().map(|c| c.name.clone()).collect::<Vec<_>>(),
                "preview": preview_chars(content, 120)
            }),
            Message::Tool { name, content, .. } => json!({
                "index": idx,
                "kind": "tool",
                "tool": name,
                "chars": message_chars(msg),
                "preview": preview_chars(content, 120)
            }),
        })
        .collect();
    let tool_indices: Vec<usize> = messages
        .iter()
        .enumerate()
        .filter_map(|(idx, msg)| matches!(msg, Message::Tool { .. }).then_some(idx))
        .collect();
    let percent_used = if context_limit > 0 {
        (total.saturating_mul(100) / context_limit) as u64
    } else {
        0
    };
    json!({
        "ok": true,
        "context_path": context_path,
        "context_limit_chars": context_limit,
        "total_messages": messages.len(),
        "total_chars": total,
        "percent_used": percent_used,
        "messages": entries,
        "tool_indices": tool_indices
    })
}

pub fn drop_tool_outputs(
    messages: &mut [Message],
    indices: Option<&[usize]>,
    keep_recent: usize,
) -> usize {
    let targets: Vec<usize> = match indices {
        Some(list) => list.to_vec(),
        None => {
            let tool_indices: Vec<usize> = messages
                .iter()
                .enumerate()
                .filter_map(|(idx, msg)| matches!(msg, Message::Tool { .. }).then_some(idx))
                .collect();
            let cutoff = tool_indices.len().saturating_sub(keep_recent);
            tool_indices.into_iter().take(cutoff).collect()
        }
    };
    let mut dropped = 0usize;
    for idx in targets {
        if let Some(Message::Tool { name, content, .. }) = messages.get_mut(idx) {
            let stub = prune_tool_content(name, content);
            if stub != *content {
                *content = stub;
                dropped += 1;
            }
        }
    }
    dropped
}

pub fn compact_message_range(
    messages: &mut Vec<Message>,
    start_index: usize,
    end_index: usize,
    summary: &str,
) -> Result<usize, HarnessError> {
    let len = messages.len();
    let mut problems: Vec<String> = Vec::new();
    if start_index < 1 {
        problems.push("start_index must be >= 1 (the first goal message is protected)".into());
    }
    if start_index >= end_index {
        problems.push("start_index must be < end_index".into());
    }
    if end_index > len {
        problems.push(format!("end_index must be <= message count ({})", len));
    }
    if summary.trim().is_empty() {
        problems.push("summary must not be empty".into());
    }
    if start_index < len && matches!(messages[start_index], Message::Tool { .. }) {
        problems.push("start_index must not point at a tool result message".into());
    }
    if end_index < len && matches!(messages[end_index], Message::Tool { .. }) {
        problems.push("end_index must not point at a tool result message".into());
    }
    if !problems.is_empty() {
        let available: Vec<usize> = (1..len)
            .filter(|idx| !matches!(messages[*idx], Message::Tool { .. }))
            .collect();
        return Err(HarnessError::new(
            "tool.bad_args",
            format!(
                "invalid compact_range [{}, {}): {}. available boundary indices: {:?}",
                start_index,
                end_index,
                problems.join("; "),
                available
            ),
        ));
    }
    let removed = end_index - start_index;
    let replacement = Message::User(format!("[context compacted: model summary]\n{}", summary));
    messages.splice(start_index..end_index, std::iter::once(replacement));
    Ok(removed)
}

pub fn is_context_overflow_error(err: &HarnessError) -> bool {
    if err.code != "llm.http" {
        return false;
    }
    let lower = err.message.to_lowercase();
    [
        "context_length_exceeded",
        "maximum context",
        "context window",
        "prompt is too long",
        "too many tokens",
        "input token count",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn deterministic_summary(early: &[Message], snapshot: &Value) -> String {
    let mut lines = vec!["[context compacted: earlier context summarized]".to_string()];
    lines.push("earlier tool activity:".into());
    for msg in early {
        match msg {
            Message::User(s) => lines.push(format!("- user: {}", s.chars().take(120).collect::<String>())),
            Message::Assistant { content, tool_calls } => {
                let calls: Vec<String> = tool_calls
                    .iter()
                    .map(|c| format!("{}({})", c.name, c.raw_arguments.chars().take(80).collect::<String>()))
                    .collect();
                if !calls.is_empty() {
                    lines.push(format!("- assistant tools: {}", calls.join(", ")));
                } else if !content.is_empty() {
                    lines.push(format!("- assistant: {}", content.chars().take(120).collect::<String>()));
                }
            }
            Message::Tool { name, content, .. } => {
                lines.push(format!("- tool {}: {}", name, content.chars().take(120).collect::<String>()));
            }
        }
    }
    lines.push("notebook snapshot:".into());
    lines.push(serde_json::to_string_pretty(snapshot).unwrap_or_else(|_| "{}".into()));
    lines.join("\n")
}

fn transcript_for_compactor(early: &[Message]) -> String {
    let mut out = String::new();
    for msg in early {
        match msg {
            Message::User(s) => out.push_str(&format!("USER: {}\n", s)),
            Message::Assistant { content, tool_calls } => {
                if !content.is_empty() {
                    out.push_str(&format!("ASSISTANT: {}\n", content));
                }
                for c in tool_calls {
                    out.push_str(&format!(
                        "TOOL_CALL {}: {}({})\n",
                        c.id,
                        c.name,
                        c.raw_arguments.chars().take(500).collect::<String>()
                    ));
                }
            }
            Message::Tool { name, content, .. } => {
                out.push_str(&format!(
                    "TOOL_RESULT {}: {}\n",
                    name,
                    content.chars().take(1000).collect::<String>()
                ));
            }
        }
    }
    out
}

pub fn compact_messages(
    messages: &mut Vec<Message>,
    budget: &AgentBudget,
    snapshot: &Value,
    compactor: Option<(&dyn LlmClient, &LlmProfile)>,
) -> usize {
    compact_messages_inner(messages, budget, snapshot, compactor, false)
}

pub fn compact_messages_force(
    messages: &mut Vec<Message>,
    budget: &AgentBudget,
    snapshot: &Value,
    compactor: Option<(&dyn LlmClient, &LlmProfile)>,
) -> usize {
    compact_messages_inner(messages, budget, snapshot, compactor, true)
}

fn compact_messages_inner(
    messages: &mut Vec<Message>,
    budget: &AgentBudget,
    snapshot: &Value,
    compactor: Option<(&dyn LlmClient, &LlmProfile)>,
    force: bool,
) -> usize {
    let limit = budget.context_char_limit;
    if !force && total_chars(messages) * 100 <= limit * 82 {
        return 0;
    }
    let keep_recent = 6usize;
    let cutoff = messages.len().saturating_sub(keep_recent);
    if cutoff == 0 {
        return 0;
    }
    let old_len = messages.len();
    let early: Vec<Message> = messages[..cutoff].to_vec();
    let recent: Vec<Message> = messages[cutoff..].to_vec();
    let mut summary_text = None;
    if let Some((client, profile)) = compactor {
        let transcript = transcript_for_compactor(&early);
        let req = vec![Message::User(format!(
            "Summarize the following investigation transcript for continuation. Keep exact addresses, tool call ids, spill paths, and notebook facts.\n\n{}",
            transcript
        ))];
        if let Ok(resp) = client.complete(
            "You compact reverse-engineering agent transcripts. Preserve exact addresses, evidence references, and negative results. Be concise.",
            &req,
            &[],
            profile,
        ) {
            let text = resp.text.trim().to_string();
            if !text.is_empty() {
                summary_text = Some(format!(
                    "[context compacted by compactor]\n{}\nnotebook snapshot:\n{}",
                    text,
                    serde_json::to_string(snapshot).unwrap_or_else(|_| "{}".into())
                ));
            }
        }
    }
    let summary = summary_text.unwrap_or_else(|| deterministic_summary(&early, snapshot));
    let mut new_messages = vec![Message::User(summary)];
    new_messages.extend(recent);
    *messages = new_messages;
    old_len.saturating_sub(messages.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{EvidenceRef, FindingInput, SessionNotebook};
    use crate::sandbox::read_artifact;
    use std::path::PathBuf;

    fn temp_ws(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xa_harness_context_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("artifacts")).unwrap();
        dir
    }

    #[test]
    fn conversation_archive_truncates_oversized_single_message() {
        let ws = temp_ws("archive_oversized");
        let session = "sess-oversized";
        let path = ensure_under(&ws, &conversation_archive_rel_path(session)).unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let huge = Message::User("x".repeat(2000));
        let line = serde_json::to_string(&huge).unwrap();
        fs::write(&path, format!("{}\n", line)).unwrap();
        let pruned = prune_conversation_archive_with_limits(&path, 500, 300).unwrap();
        assert!(pruned);
        let after = fs::read_to_string(&path).unwrap();
        assert!(after.len() <= 310, "archive still too large: {}", after.len());
        let parsed: Message =
            serde_json::from_str(after.lines().next().unwrap()).unwrap();
        match parsed {
            Message::User(content) => assert!(content.contains("archive truncated")),
            other => panic!("unexpected message: {:?}", other),
        }
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn conversation_archive_concurrent_appends_are_serialized() {
        let ws = temp_ws("archive_concurrent");
        let session = "sess-concurrent";
        let mut handles = Vec::new();
        for thread in 0..8 {
            let ws = ws.clone();
            handles.push(std::thread::spawn(move || {
                for index in 0..5 {
                    append_conversation_archive(
                        &ws,
                        session,
                        &[Message::User(format!("t{}-i{}", thread, index))],
                    )
                    .unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let path = ensure_under(&ws, &conversation_archive_rel_path(session)).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().filter(|line| !line.trim().is_empty()).collect();
        assert_eq!(lines.len(), 40);
        for line in lines {
            serde_json::from_str::<Message>(line).unwrap();
        }
        let held = acquire_conversation_archive_lock(&path).unwrap();
        assert!(try_acquire_conversation_archive_lock(&path)
            .unwrap()
            .is_none());
        drop(held);
        assert!(try_acquire_conversation_archive_lock(&path)
            .unwrap()
            .is_some());
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn conversation_archive_drops_partial_tail_before_append() {
        let ws = temp_ws("archive_partial");
        let session = "sess-partial";
        let path = ensure_under(&ws, &conversation_archive_rel_path(session)).unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let first = serde_json::to_string(&Message::User("good line".into())).unwrap();
        fs::write(&path, format!("{}\n{{\"User\":\"trunc", first)).unwrap();
        append_conversation_archive(
            &ws,
            session,
            &[Message::User("next line".into())],
        )
        .unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().filter(|line| !line.trim().is_empty()).collect();
        assert_eq!(lines.len(), 2);
        assert!(text.contains("good line"));
        assert!(text.contains("next line"));
        assert!(!text.contains("trunc"));
        for line in lines {
            serde_json::from_str::<Message>(line).unwrap();
        }
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn conversation_archive_retention_keeps_newest_lines() {
        let ws = temp_ws("archive_retention");
        let session = "sess-retention";
        let path = ensure_under(&ws, &conversation_archive_rel_path(session)).unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut text = String::new();
        for index in 0..8 {
            let message = Message::User(format!("message-{:02}-{}", index, "x".repeat(80)));
            text.push_str(&serde_json::to_string(&message).unwrap());
            text.push('\n');
        }
        fs::write(&path, &text).unwrap();
        let pruned = prune_conversation_archive_with_limits(&path, 500, 300).unwrap();
        assert!(pruned);
        let after = fs::read_to_string(&path).unwrap();
        assert!(!after.contains("message-00"));
        assert!(after.contains("message-07"));
        let lines: Vec<&str> = after.lines().filter(|line| !line.trim().is_empty()).collect();
        assert!(lines.len() < 8);
        for line in lines {
            serde_json::from_str::<Message>(line).unwrap();
        }
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn conversation_archive_migrates_legacy_json_and_appends_jsonl() {
        let ws = temp_ws("archive_migrate");
        let session = "sess-archive";
        let dir = ws.join("artifacts/harness").join(session);
        fs::create_dir_all(&dir).unwrap();
        let legacy = vec![
            Message::User("legacy user".into()),
            Message::Assistant {
                content: "legacy answer".into(),
                tool_calls: Vec::new(),
            },
        ];
        let legacy_path = ensure_under(
            &ws,
            &legacy_conversation_archive_rel_path(session),
        )
        .unwrap();
        write_json_atomic(
            &legacy_path,
            &json!({ "session_id": session, "messages": legacy }),
        )
        .unwrap();
        let seeded =
            ensure_conversation_archive_seeded(&ws, session, &[]).unwrap();
        assert!(seeded);
        append_conversation_archive(
            &ws,
            session,
            &[Message::User("new turn".into())],
        )
        .unwrap();
        let archive_path =
            ensure_under(&ws, &conversation_archive_rel_path(session)).unwrap();
        let text = fs::read_to_string(&archive_path).unwrap();
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines.len(), 3);
        assert!(text.contains("legacy user"));
        assert!(text.contains("new turn"));
        assert!(legacy_path.is_file());
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn spill_writes_file_and_returns_compact_inline() {
        let ws = temp_ws("spill");
        let big = json!({"ok": true, "rows": (0..2000).map(|i| format!("row-{}", i)).collect::<Vec<_>>()});
        let out = spill_if_large(&ws, "s1", 1, "decompile_query", &big, 1000).unwrap();
        assert_eq!(out["truncated"], true);
        assert_eq!(out["ok"], true);
        let spill = out["spill"].as_str().unwrap().to_string();
        assert_eq!(spill, "artifacts/harness/s1/spills/0001-decompile_query.json");
        assert!(ws.join(&spill).is_file());
        assert!(out["preview_head"].as_str().unwrap().len() <= 1000);
        let read = read_artifact(&ws, &spill, "text", 0, 100).unwrap();
        assert!(read["content"].as_str().unwrap().starts_with("{"));
        let small = json!({"ok": true});
        assert_eq!(spill_if_large(&ws, "s1", 2, "x", &small, 1000).unwrap(), small);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn prune_keeps_recent_eight_and_compacts_old_tools() {
        let budget = AgentBudget {
            context_char_limit: 1000,
            ..Default::default()
        };
        let mut msgs = Vec::new();
        for i in 0..10 {
            msgs.push(Message::User(format!("u{}", i)));
            msgs.push(Message::Tool {
                tool_call_id: format!("c{}", i),
                name: "decompile_query".into(),
                content: json!({"ok": true, "rows": "x".repeat(800), "spill": "artifacts/harness/s/spills/0001-x.json"}).to_string(),
            });
        }
        let before_recent: Vec<String> = msgs[msgs.len() - 8..]
            .iter()
            .map(|m| format!("{:?}", m))
            .collect();
        let pruned = prune_messages(&mut msgs, &budget);
        assert!(pruned > 0);
        let after_recent: Vec<String> = msgs[msgs.len() - 8..]
            .iter()
            .map(|m| format!("{:?}", m))
            .collect();
        assert_eq!(before_recent, after_recent);
        let Message::Tool { content, .. } = &msgs[1] else { panic!() };
        let stub: Value = serde_json::from_str(content).unwrap();
        assert_eq!(stub["pruned"], true);
        assert_eq!(stub["tool"], "decompile_query");
        assert_eq!(stub["spill"], "artifacts/harness/s/spills/0001-x.json");
        assert!(content.len() < 600);
    }

    #[test]
    fn compact_preserves_addresses_and_negatives() {
        let ws = temp_ws("compact");
        fs::write(ws.join("artifacts/real.json"), "{}").unwrap();
        let mut nb = SessionNotebook::new("s", "sha", "goal", Some("native-fd".into()), None);
        nb.add_finding(
            &ws,
            &json!({"stages": []}),
            FindingInput {
                summary: "calls rpm at 0x401234".into(),
                category: "OBSERVED".into(),
                confidence: "high".into(),
                addresses: vec!["0x401234".into()],
                evidence: vec![EvidenceRef { kind: "artifact".into(), reference: "artifacts/real.json".into(), note: None }],
                created_by: "static".into(),
            },
        )
        .unwrap();
        nb.add_negative_result("module 0x400000-0x408000", "xrefs address=0x401000", "no direct refs", "static");
        let snapshot = nb.compact_snapshot();
        let budget = AgentBudget {
            context_char_limit: 1000,
            ..Default::default()
        };
        let mut msgs = Vec::new();
        for i in 0..8 {
            msgs.push(Message::User(format!("burst-{}-{}", i, "z".repeat(500))));
        }
        // ensure last 6 preserved
        let last_two = format!("{:?}{:?}", msgs[msgs.len() - 2], msgs[msgs.len() - 1]);
        let removed = compact_messages(&mut msgs, &budget, &snapshot, None);
        assert!(removed > 0);
        assert_eq!(msgs.len(), 7);
        let Message::User(summary) = &msgs[0] else { panic!() };
        assert!(summary.contains("0x401234"));
        assert!(summary.contains("xrefs address=0x401000"));
        assert!(summary.contains("no direct refs"));
        assert!(summary.contains("notebook snapshot"));
        let tail = format!("{:?}{:?}", msgs[msgs.len() - 2], msgs[msgs.len() - 1]);
        assert_eq!(tail, last_two);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn budget_tracker_four_stop_reasons() {
        let mut b = AgentBudget {
            max_steps: 2,
            max_tool_calls: 2,
            max_input_tokens: 100,
            max_output_tokens: 50,
            max_wall_sec: 600,
            budget_mode: BudgetMode::Hard,
            ..Default::default()
        };
        let mut t = BudgetTracker::new(b.clone());
        assert!(t.check().is_none());
        t.add_step();
        t.add_step();
        assert_eq!(t.check(), Some("budget.steps"));

        b.max_steps = 10;
        let mut t = BudgetTracker::new(b.clone());
        t.add_tool_call();
        t.add_tool_call();
        assert_eq!(t.check(), Some("budget.tool_calls"));

        let mut t = BudgetTracker::new(b.clone());
        t.add_usage(100, 0);
        assert_eq!(t.check(), Some("budget.tokens"));
        let mut t = BudgetTracker::new(b.clone());
        t.add_usage(0, 50);
        assert_eq!(t.check(), Some("budget.tokens"));

        b.max_wall_sec = 0;
        let t = BudgetTracker::new(b.clone());
        assert_eq!(t.check(), None);
    }

    #[test]
    fn soft_budget_modes_and_isolated_child_usage() {
        let b = AgentBudget {
            max_steps: 2,
            max_tool_calls: 2,
            max_input_tokens: 100,
            max_output_tokens: 50,
            max_wall_sec: 600,
            budget_mode: BudgetMode::SoftOnly,
            ..Default::default()
        };
        let mut t = BudgetTracker::new(b.clone());
        t.add_step();
        assert_eq!(t.evaluate(), BudgetCheck::Ok);
        t.add_step();
        match t.evaluate() {
            BudgetCheck::SoftNotice {
                dimension,
                milestone,
                summary,
            } => {
                assert_eq!(dimension, "steps");
                assert_eq!(milestone, 1);
                assert!(summary.contains("steps 2/2"));
            }
            other => panic!("expected soft notice, got {:?}", other),
        }
        assert_eq!(t.evaluate(), BudgetCheck::Ok);
        assert_eq!(t.soft_notices, 1);
        assert_eq!(t.check(), None);
        t.add_step();
        match t.evaluate() {
            BudgetCheck::SoftNotice {
                dimension,
                milestone,
                ..
            } => {
                assert_eq!(dimension, "steps");
                assert_eq!(milestone, 2);
            }
            other => panic!("expected 1.5x soft notice, got {:?}", other),
        }
        assert_eq!(t.soft_notices, 2);
        assert_eq!(t.check(), None);
        assert!(t.any_soft_exceeded());
        let line = t.status_line(40);
        assert!(line.contains("[harness] turn 3 | context 40/"));
        assert!(line.contains("soft_budget: exceeded"));
        t.add_step();
        t.add_step();
        t.add_step();
        assert_eq!(t.check(), None, "SoftOnly must never hard stop");

        let zero = AgentBudget {
            max_steps: 0,
            max_tool_calls: 0,
            max_input_tokens: 0,
            max_output_tokens: 0,
            max_wall_sec: 0,
            budget_mode: BudgetMode::SoftOnly,
            ..Default::default()
        };
        let mut zt = BudgetTracker::new(zero);
        zt.add_step();
        zt.add_tool_call();
        zt.add_usage(999_999, 999_999);
        assert_eq!(zt.evaluate(), BudgetCheck::Ok);
        assert_eq!(zt.check(), None);
        assert!(!zt.any_soft_exceeded());

        let mut cap_budget = b.clone();
        cap_budget.budget_mode = BudgetMode::SoftWithCap15x;
        cap_budget.max_steps = 0;
        let mut ct = BudgetTracker::new(cap_budget);
        ct.add_tool_call();
        assert_eq!(ct.evaluate(), BudgetCheck::Ok);
        ct.add_tool_call();
        match ct.evaluate() {
            BudgetCheck::SoftNotice {
                dimension,
                milestone,
                ..
            } => {
                assert_eq!(dimension, "tool_calls");
                assert_eq!(milestone, 1);
            }
            other => panic!("expected 1.0x soft notice, got {:?}", other),
        }
        assert_eq!(ct.check(), None);
        ct.add_tool_call();
        assert_eq!(ct.evaluate(), BudgetCheck::HardStop("budget.tool_calls"));
        assert_eq!(ct.check(), Some("budget.tool_calls"));

        let mut hard_budget = b.clone();
        hard_budget.budget_mode = BudgetMode::Hard;
        hard_budget.max_steps = 0;
        let mut ht = BudgetTracker::new(hard_budget);
        ht.add_tool_call();
        assert_eq!(ht.evaluate(), BudgetCheck::Ok);
        ht.add_tool_call();
        assert_eq!(ht.evaluate(), BudgetCheck::HardStop("budget.tool_calls"));
        assert_eq!(ht.check(), Some("budget.tool_calls"));

        let mut parent = BudgetTracker::new(AgentBudget::default());
        let child_budget = parent.child_budget(&AgentBudget::default().for_role(10, 16));
        assert_eq!(child_budget.budget_mode, BudgetMode::SoftWithCap15x);
        assert_eq!(child_budget.max_steps, 10);
        assert_eq!(child_budget.max_tool_calls, 16);
        assert_eq!(child_budget.max_wall_sec, 600);
        let mut child = BudgetTracker::new(child_budget);
        child.add_step();
        child.add_tool_call();
        child.add_usage(10, 5);
        parent.add_step();
        parent.merge_usage(&child);
        assert_eq!(parent.steps, 1);
        assert_eq!(parent.tool_calls, 0);
        assert_eq!(parent.input_tokens, 0);
        assert_eq!(parent.output_tokens, 0);
        assert_eq!(parent.child_steps, 1);
        assert_eq!(parent.child_tool_calls, 1);
        assert_eq!(parent.child_input_tokens, 10);
        assert_eq!(parent.child_output_tokens, 5);
    }
}
