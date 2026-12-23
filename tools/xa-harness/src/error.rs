use serde_json::{json, Value};
use std::fmt;

#[derive(Debug, Clone)]
pub struct HarnessError {
    pub code: String,
    pub message: String,
    pub gate: Option<String>,
    pub detail: Option<Value>,
}

impl HarnessError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            gate: None,
            detail: None,
        }
    }

    pub fn gate(gate: impl Into<String>, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            gate: Some(gate.into()),
            detail: None,
        }
    }

    pub fn with_detail(mut self, detail: Value) -> Self {
        self.detail = Some(detail);
        self
    }

    pub fn to_json_value(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("ok".into(), json!(false));
        obj.insert("code".into(), json!(self.code));
        obj.insert("message".into(), json!(self.message));
        if let Some(gate) = &self.gate {
            obj.insert("gate".into(), json!(gate));
        }
        if let Some(detail) = &self.detail {
            obj.insert("detail".into(), detail.clone());
        }
        Value::Object(obj)
    }
}

impl fmt::Display for HarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for HarnessError {}

impl From<std::io::Error> for HarnessError {
    fn from(err: std::io::Error) -> Self {
        HarnessError::new("io.error", err.to_string())
    }
}

impl From<serde_json::Error> for HarnessError {
    fn from(err: serde_json::Error) -> Self {
        HarnessError::new("json.error", err.to_string())
    }
}
