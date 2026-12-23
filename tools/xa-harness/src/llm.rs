use crate::config::{LlmProfile, LlmProvider};
use crate::error::HarnessError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Message {
    User(String),
    Assistant {
        content: String,
        tool_calls: Vec<ToolCall>,
    },
    Tool {
        tool_call_id: String,
        name: String,
        content: String,
    },
}

#[derive(Debug, Clone)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
    pub raw_arguments: String,
    pub parse_error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct LlmResponse {
    pub text: String,
    pub tool_calls: Vec<ToolCall>,
    pub stop_reason: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub model: String,
}

pub trait LlmClient: Send + Sync {
    fn complete(
        &self,
        system: &str,
        messages: &[Message],
        tools: &[ToolDef],
        profile: &LlmProfile,
    ) -> Result<LlmResponse, HarnessError>;

    fn complete_with_retry_hook(
        &self,
        system: &str,
        messages: &[Message],
        tools: &[ToolDef],
        profile: &LlmProfile,
        _on_retry: &dyn Fn(u32, u32, u64, &str),
    ) -> Result<LlmResponse, HarnessError> {
        self.complete(system, messages, tools, profile)
    }
}

pub struct HttpLlmClient;

impl HttpLlmClient {
    pub fn new() -> Self {
        Self
    }
}

impl Default for HttpLlmClient {
    fn default() -> Self {
        Self::new()
    }
}

fn openai_messages(system: &str, messages: &[Message]) -> Vec<Value> {
    let mut out = vec![json!({"role": "system", "content": system})];
    for msg in messages {
        match msg {
            Message::User(text) => out.push(json!({"role": "user", "content": text})),
            Message::Assistant { content, tool_calls } => {
                let calls: Vec<Value> = tool_calls
                    .iter()
                    .map(|c| {
                        json!({
                            "id": c.id,
                            "type": "function",
                            "function": {
                                "name": c.name,
                                "arguments": if c.raw_arguments.is_empty() {
                                    c.arguments.to_string()
                                } else {
                                    c.raw_arguments.clone()
                                }
                            }
                        })
                    })
                    .collect();
                let mut obj = json!({"role": "assistant", "content": content});
                if !calls.is_empty() {
                    obj["tool_calls"] = Value::Array(calls);
                }
                out.push(obj);
            }
            Message::Tool { tool_call_id, name, content } => {
                out.push(json!({
                    "role": "tool",
                    "tool_call_id": tool_call_id,
                    "name": name,
                    "content": content
                }));
            }
        }
    }
    out
}

fn openai_tools(tools: &[ToolDef]) -> Vec<Value> {
    tools
        .iter()
        .map(|t| {
            json!({
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.input_schema
                }
            })
        })
        .collect()
}

fn openai_body(system: &str, messages: &[Message], tools: &[ToolDef], profile: &LlmProfile) -> Value {
    let mut body = json!({
        "model": profile.model,
        "messages": openai_messages(system, messages),
        "max_tokens": profile.max_tokens
    });
    if !tools.is_empty() {
        body["tools"] = Value::Array(openai_tools(tools));
    }
    if let Some(temp) = profile.temperature {
        body["temperature"] = json!(temp);
    }
    if let Some(effort) = profile.reasoning_effort.as_deref().filter(|s| !s.trim().is_empty()) {
        body["reasoning_effort"] = json!(effort);
    }
    body
}

fn anthropic_messages(messages: &[Message]) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let mut pending_tool_results: Vec<Value> = Vec::new();

    fn flush(out: &mut Vec<Value>, pending: &mut Vec<Value>) {
        if !pending.is_empty() {
            let blocks = std::mem::take(pending);
            out.push(json!({"role": "user", "content": blocks}));
        }
    }

    for msg in messages {
        match msg {
            Message::User(text) => {
                flush(&mut out, &mut pending_tool_results);
                let block = json!({"type": "text", "text": text});
                let merged = out
                    .last_mut()
                    .filter(|last| last.get("role").and_then(|v| v.as_str()) == Some("user"))
                    .and_then(|last| last.get_mut("content").and_then(|c| c.as_array_mut()))
                    .map(|arr| arr.push(block.clone()))
                    .is_some();
                if !merged {
                    out.push(json!({"role": "user", "content": [block]}));
                }
            }
            Message::Assistant { content, tool_calls } => {
                flush(&mut out, &mut pending_tool_results);
                let mut blocks: Vec<Value> = Vec::new();
                if !content.is_empty() {
                    blocks.push(json!({"type": "text", "text": content}));
                }
                for call in tool_calls {
                    let input = if call.parse_error.is_some() {
                        json!({})
                    } else {
                        call.arguments.clone()
                    };
                    blocks.push(json!({
                        "type": "tool_use",
                        "id": call.id,
                        "name": call.name,
                        "input": input
                    }));
                }
                if !blocks.is_empty() {
                    out.push(json!({"role": "assistant", "content": blocks}));
                }
            }
            Message::Tool { tool_call_id, name, content } => {
                let _ = name;
                pending_tool_results.push(json!({
                    "type": "tool_result",
                    "tool_use_id": tool_call_id,
                    "content": content
                }));
            }
        }
    }
    flush(&mut out, &mut pending_tool_results);
    out
}

fn anthropic_tools(tools: &[ToolDef]) -> Vec<Value> {
    tools
        .iter()
        .map(|t| {
            json!({
                "name": t.name,
                "description": t.description,
                "input_schema": t.input_schema
            })
        })
        .collect()
}

fn thinking_budget(effort: &str) -> Result<u64, HarnessError> {
    match effort.trim().to_lowercase().as_str() {
        "low" => Ok(1024),
        "medium" => Ok(4096),
        "high" => Ok(8192),
        "xhigh" => Ok(16384),
        other => Err(HarnessError::gate(
            "llm.config",
            "llm.missing_config",
            format!("unsupported reasoning_effort: {}", other),
        )),
    }
}

fn anthropic_body(system: &str, messages: &[Message], tools: &[ToolDef], profile: &LlmProfile) -> Result<Value, HarnessError> {
    let mut max_tokens = profile.max_tokens;
    let mut body = json!({
        "model": profile.model,
        "system": system,
        "messages": anthropic_messages(messages),
        "max_tokens": max_tokens
    });
    if !tools.is_empty() {
        body["tools"] = Value::Array(anthropic_tools(tools));
    }
    let effort = profile
        .reasoning_effort
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(effort) = effort {
        let budget = thinking_budget(effort)?;
        if max_tokens <= budget {
            max_tokens = budget + 1024;
            body["max_tokens"] = json!(max_tokens);
        }
        body["thinking"] = json!({"type": "enabled", "budget_tokens": budget});
    } else if let Some(temp) = profile.temperature {
        body["temperature"] = json!(temp);
    }
    Ok(body)
}

fn parse_tool_call(id: String, name: String, raw_arguments: String) -> ToolCall {
    match serde_json::from_str::<Value>(&raw_arguments) {
        Ok(args) => ToolCall { id, name, arguments: args, raw_arguments, parse_error: None },
        Err(err) => ToolCall {
            id,
            name,
            arguments: Value::Null,
            raw_arguments,
            parse_error: Some(err.to_string()),
        },
    }
}

fn parse_openai_response(v: &Value, profile: &LlmProfile) -> Result<LlmResponse, HarnessError> {
    let choice = v
        .get("choices")
        .and_then(|c| c.get(0))
        .ok_or_else(|| HarnessError::new("llm.http", "openai response missing choices"))?;
    let message = choice.get("message").cloned().unwrap_or_else(|| json!({}));
    let text = message.get("content").and_then(|c| c.as_str()).unwrap_or("").to_string();
    let mut calls = Vec::new();
    if let Some(arr) = message.get("tool_calls").and_then(|t| t.as_array()) {
        for item in arr {
            let id = item.get("id").and_then(|s| s.as_str()).unwrap_or("").to_string();
            let func = item.get("function").cloned().unwrap_or_else(|| json!({}));
            let name = func.get("name").and_then(|s| s.as_str()).unwrap_or("").to_string();
            let raw = match func.get("arguments") {
                Some(Value::String(s)) => s.clone(),
                Some(other) => other.to_string(),
                None => "{}".to_string(),
            };
            calls.push(parse_tool_call(id, name, raw));
        }
    }
    let usage = v.get("usage").cloned().unwrap_or_else(|| json!({}));
    Ok(LlmResponse {
        text,
        tool_calls: calls,
        stop_reason: choice
            .get("finish_reason")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
        input_tokens: usage.get("prompt_tokens").and_then(|n| n.as_u64()).unwrap_or(0),
        output_tokens: usage.get("completion_tokens").and_then(|n| n.as_u64()).unwrap_or(0),
        model: v
            .get("model")
            .and_then(|s| s.as_str())
            .unwrap_or(&profile.model)
            .to_string(),
    })
}

fn parse_anthropic_response(v: &Value, profile: &LlmProfile) -> Result<LlmResponse, HarnessError> {
    let content = v
        .get("content")
        .and_then(|c| c.as_array())
        .ok_or_else(|| HarnessError::new("llm.http", "anthropic response missing content"))?;
    let mut text = String::new();
    let mut calls = Vec::new();
    for block in content {
        match block.get("type").and_then(|t| t.as_str()).unwrap_or("") {
            "text" => {
                if let Some(t) = block.get("text").and_then(|s| s.as_str()) {
                    text.push_str(t);
                }
            }
            "tool_use" => {
                let id = block.get("id").and_then(|s| s.as_str()).unwrap_or("").to_string();
                let name = block.get("name").and_then(|s| s.as_str()).unwrap_or("").to_string();
                let input = block.get("input").cloned().unwrap_or_else(|| json!({}));
                let raw = input.to_string();
                calls.push(ToolCall {
                    id,
                    name,
                    arguments: input,
                    raw_arguments: raw,
                    parse_error: None,
                });
            }
            _ => {}
        }
    }
    let usage = v.get("usage").cloned().unwrap_or_else(|| json!({}));
    Ok(LlmResponse {
        text,
        tool_calls: calls,
        stop_reason: v.get("stop_reason").and_then(|s| s.as_str()).unwrap_or("").to_string(),
        input_tokens: usage.get("input_tokens").and_then(|n| n.as_u64()).unwrap_or(0),
        output_tokens: usage.get("output_tokens").and_then(|n| n.as_u64()).unwrap_or(0),
        model: v
            .get("model")
            .and_then(|s| s.as_str())
            .unwrap_or(&profile.model)
            .to_string(),
    })
}

fn retry_after_secs(resp: &ureq::Response) -> Option<u64> {
    resp.header("Retry-After").and_then(|v| v.trim().parse::<u64>().ok())
}

fn is_transient_status(code: u16) -> bool {
    matches!(code, 429 | 500 | 502 | 503 | 504)
}

fn is_transient_transport(msg: &str) -> bool {
    let lower = msg.to_lowercase();
    if lower.contains("certificate") || lower.contains("invalid url") || lower.contains("dns") {
        return false;
    }
    lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("connection")
        || lower.contains("connect")
        || lower.contains("reset")
        || lower.contains("closed")
        || lower.contains("broken pipe")
        || lower.contains("os error")
}

impl LlmClient for HttpLlmClient {
    fn complete(
        &self,
        system: &str,
        messages: &[Message],
        tools: &[ToolDef],
        profile: &LlmProfile,
    ) -> Result<LlmResponse, HarnessError> {
        self.complete_with_retry_hook(system, messages, tools, profile, &|_, _, _, _| {})
    }

    fn complete_with_retry_hook(
        &self,
        system: &str,
        messages: &[Message],
        tools: &[ToolDef],
        profile: &LlmProfile,
        on_retry: &dyn Fn(u32, u32, u64, &str),
    ) -> Result<LlmResponse, HarnessError> {
        let url = match profile.provider {
            LlmProvider::OpenAi => format!(
                "{}/chat/completions",
                profile.base_url.trim_end_matches('/')
            ),
            LlmProvider::Anthropic => {
                let base = profile.base_url.trim_end_matches('/');
                if base.ends_with("/v1") {
                    format!("{}/messages", base)
                } else {
                    format!("{}/v1/messages", base)
                }
            }
        };
        let body = match profile.provider {
            LlmProvider::OpenAi => openai_body(system, messages, tools, profile),
            LlmProvider::Anthropic => anthropic_body(system, messages, tools, profile)?,
        };
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(profile.timeout_sec.max(1)))
            .build();
        let body_text = body.to_string();
        let mut attempt: u32 = 0;
        loop {
            let mut req = agent
                .post(&url)
                .set("Content-Type", "application/json");
            match profile.provider {
                LlmProvider::OpenAi => {
                    if !profile.api_key.is_empty() {
                        req = req.set("Authorization", &format!("Bearer {}", profile.api_key));
                    }
                }
                LlmProvider::Anthropic => {
                    if !profile.api_key.is_empty() {
                        req = req.set("x-api-key", &profile.api_key);
                    }
                    req = req.set("anthropic-version", "2023-06-01");
                }
            }
            for (k, v) in &profile.extra_headers {
                req = req.set(k, v);
            }
            match req.send_string(&body_text) {
                Ok(resp) => {
                    let text = resp
                        .into_string()
                        .map_err(|e| HarnessError::new("llm.http", e.to_string()))?;
                    let value: Value = serde_json::from_str(&text).map_err(|e| {
                        HarnessError::new("llm.http", format!("invalid json response: {} ({})", e, text.chars().take(200).collect::<String>()))
                    })?;
                    return match profile.provider {
                        LlmProvider::OpenAi => parse_openai_response(&value, profile),
                        LlmProvider::Anthropic => parse_anthropic_response(&value, profile),
                    };
                }
                Err(ureq::Error::Status(code, resp)) => {
                    let wait = retry_after_secs(&resp);
                    let err_body = resp.into_string().unwrap_or_default();
                    if is_transient_status(code) && attempt < 2 {
                        let delay = wait
                            .unwrap_or(1u64 << attempt)
                            .min(15);
                        let summary = format!(
                            "llm http {}: {}",
                            code,
                            err_body.chars().take(200).collect::<String>()
                        );
                        on_retry(attempt + 1, 2, delay, &summary);
                        if delay > 0 {
                            thread::sleep(Duration::from_secs(delay));
                        }
                        attempt += 1;
                        continue;
                    }
                    return Err(HarnessError::new(
                        "llm.http",
                        format!("llm http {}: {}", code, err_body.chars().take(500).collect::<String>()),
                    ));
                }
                Err(ureq::Error::Transport(t)) => {
                    let msg = t.to_string();
                    if is_transient_transport(&msg) && attempt < 2 {
                        let delay = (1u64 << attempt).min(15);
                        on_retry(attempt + 1, 2, delay, &format!("llm transport: {}", msg));
                        if delay > 0 {
                            thread::sleep(Duration::from_secs(delay));
                        }
                        attempt += 1;
                        continue;
                    }
                    return Err(HarnessError::new("llm.http", format!("llm transport: {}", msg)));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    struct Server {
        addr: String,
        requests: Arc<Mutex<Vec<(String, String, Value)>>>,
    }

    fn spawn_server(responses: Vec<(u16, Vec<(String, String)>, String)>) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let req_clone = requests.clone();
        thread::spawn(move || {
            for (status, headers, body) in responses {
                let Ok((mut stream, _)) = listener.accept() else { break };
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
                let Some(pos) = header_end else { continue };
                let head = String::from_utf8_lossy(&raw[..pos]).to_string();
                let mut content_len = 0usize;
                for line in head.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body_bytes = raw[pos + 4..].to_vec();
                while body_bytes.len() < content_len {
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    body_bytes.extend_from_slice(&buf[..n]);
                }
                let body_str = String::from_utf8_lossy(&body_bytes).to_string();
                let parsed_body: Value = serde_json::from_str(&body_str).unwrap_or(Value::Null);
                let first_line = head.lines().next().unwrap_or("").to_string();
                req_clone.lock().unwrap().push((first_line, head, parsed_body));
                let mut resp = format!("HTTP/1.1 {} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n", status, body.len());
                for (k, v) in headers {
                    resp.push_str(&format!("{}: {}\r\n", k, v));
                }
                resp.push_str("\r\n");
                resp.push_str(&body);
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        Server { addr: addr.to_string(), requests }
    }

    fn profile(provider: LlmProvider, base_url: String) -> LlmProfile {
        LlmProfile {
            provider,
            model: "test-model".into(),
            api_key: "sk-test".into(),
            base_url,
            timeout_sec: 10,
            max_tokens: 2048,
            temperature: Some(0.0),
            reasoning_effort: None,
            extra_headers: BTreeMap::new(),
        }
    }

    #[test]
    fn openai_roundtrip_bad_args_and_header() {
        let reply = json!({
            "model": "test-model",
            "choices": [{
                "message": {
                    "content": "thinking",
                    "tool_calls": [
                        {"id": "c1", "type": "function", "function": {"name": "read_artifact", "arguments": "{bad json"}},
                        {"id": "c2", "type": "function", "function": {"name": "list_artifacts", "arguments": "{\"x\":1}"}}
                    ]
                },
                "finish_reason": "tool_calls"
            }],
            "usage": {"prompt_tokens": 11, "completion_tokens": 7}
        })
        .to_string();
        let server = spawn_server(vec![(200, vec![], reply)]);
        let client = HttpLlmClient::new();
        let tools = vec![ToolDef {
            name: "list_artifacts".into(),
            description: "list".into(),
            input_schema: json!({"type": "object", "properties": {}}),
        }];
        let resp = client
            .complete("sys", &[Message::User("hi".into())], &tools, &profile(LlmProvider::OpenAi, format!("http://{}/v1", server.addr)))
            .unwrap();
        assert_eq!(resp.text, "thinking");
        assert_eq!(resp.input_tokens, 11);
        assert_eq!(resp.tool_calls.len(), 2);
        assert!(resp.tool_calls[0].parse_error.is_some());
        assert!(resp.tool_calls[1].parse_error.is_none());
        let reqs = server.requests.lock().unwrap();
        assert!(reqs[0].0.contains("/v1/chat/completions"));
        assert!(reqs[0].1.contains("Bearer sk-test"));
        assert_eq!(reqs[0].2["messages"][0]["role"], "system");
        assert!(reqs[0].2.get("reasoning_effort").is_none());
    }

    #[test]
    fn anthropic_serialization_and_thinking() {
        let reply = json!({
            "model": "test-model",
            "content": [
                {"type": "text", "text": "hello"},
                {"type": "tool_use", "id": "t1", "name": "decode_bytes", "input": {"ops": []}}
            ],
            "stop_reason": "tool_use",
            "usage": {"input_tokens": 5, "output_tokens": 3}
        })
        .to_string();
        let server = spawn_server(vec![(200, vec![], reply)]);
        let client = HttpLlmClient::new();
        let mut prof = profile(LlmProvider::Anthropic, format!("http://{}", server.addr));
        prof.reasoning_effort = Some("high".into());
        let msgs = vec![
            Message::User("go".into()),
            Message::Assistant {
                content: "ok".into(),
                tool_calls: vec![ToolCall {
                    id: "t1".into(),
                    name: "decode_bytes".into(),
                    arguments: json!({}),
                    raw_arguments: "{}".into(),
                    parse_error: None,
                }],
            },
            Message::Tool { tool_call_id: "t1".into(), name: "decode_bytes".into(), content: "r1".into() },
            Message::Tool { tool_call_id: "t2".into(), name: "decode_bytes".into(), content: "r2".into() },
        ];
        let resp = client.complete("sys", &msgs, &[], &prof).unwrap();
        assert_eq!(resp.text, "hello");
        assert_eq!(resp.tool_calls[0].arguments["ops"], json!([]));
        let reqs = server.requests.lock().unwrap();
        assert!(reqs[0].0.contains("/v1/messages"));
        assert!(reqs[0].1.contains("x-api-key: sk-test"));
        assert!(reqs[0].1.contains("anthropic-version: 2023-06-01"));
        assert_eq!(reqs[0].2["thinking"]["budget_tokens"], 8192);
        assert!(reqs[0].2.get("temperature").is_none());
        assert!(reqs[0].2["max_tokens"].as_u64().unwrap() > 8192);
        let msgs_out = reqs[0].2["messages"].as_array().unwrap();
        let last = msgs_out.last().unwrap();
        assert_eq!(last["role"], "user");
        assert_eq!(last["content"].as_array().unwrap().len(), 2);
        assert_eq!(last["content"][0]["type"], "tool_result");
    }

    #[test]
    fn retries_429_honoring_retry_after_and_fails_fast_on_401() {
        let ok_reply = json!({
            "model": "test-model",
            "choices": [{"message": {"content": "done"}, "finish_reason": "stop"}]
        })
        .to_string();
        let server = spawn_server(vec![
            (429, vec![("Retry-After".into(), "0".into())], "{\"error\":\"rate\"}".into()),
            (200, vec![], ok_reply),
        ]);
        let client = HttpLlmClient::new();
        let resp = client
            .complete("sys", &[Message::User("hi".into())], &[], &profile(LlmProvider::OpenAi, format!("http://{}/v1", server.addr)))
            .unwrap();
        assert_eq!(resp.text, "done");
        assert_eq!(server.requests.lock().unwrap().len(), 2);

        let server2 = spawn_server(vec![(401, vec![], "{\"error\":\"unauth\"}".into())]);
        let err = client
            .complete("sys", &[Message::User("hi".into())], &[], &profile(LlmProvider::OpenAi, format!("http://{}/v1", server2.addr)))
            .unwrap_err();
        assert_eq!(err.code, "llm.http");
        assert!(err.message.contains("401"));
        assert_eq!(server2.requests.lock().unwrap().len(), 1);
    }
}
