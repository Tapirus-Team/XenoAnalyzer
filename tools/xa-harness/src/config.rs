use crate::error::HarnessError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LlmProvider {
    OpenAi,
    Anthropic,
}

impl LlmProvider {
    pub fn parse(s: &str) -> Result<Self, HarnessError> {
        match s.trim().to_lowercase().as_str() {
            "openai" | "openai-compatible" | "openai_compatible" => Ok(LlmProvider::OpenAi),
            "anthropic" => Ok(LlmProvider::Anthropic),
            other => Err(HarnessError::gate(
                "llm.config",
                "llm.missing_config",
                format!("unsupported llm provider: {}", other),
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            LlmProvider::OpenAi => "openai",
            LlmProvider::Anthropic => "anthropic",
        }
    }

    pub fn default_base_url(&self) -> &'static str {
        match self {
            LlmProvider::OpenAi => "https://api.openai.com/v1",
            LlmProvider::Anthropic => "https://api.anthropic.com",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmProfile {
    pub provider: LlmProvider,
    pub model: String,
    pub api_key: String,
    pub base_url: String,
    pub timeout_sec: u64,
    pub max_tokens: u64,
    pub temperature: Option<f64>,
    pub reasoning_effort: Option<String>,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LlmOverrides {
    pub provider: Option<String>,
    pub model: Option<String>,
    pub api_key: Option<String>,
    pub base_url: Option<String>,
    pub timeout_sec: Option<u64>,
    pub max_tokens: Option<u64>,
    pub temperature: Option<f64>,
    pub reasoning_effort: Option<String>,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default)]
struct Layer {
    provider: Option<String>,
    model: Option<String>,
    api_key: Option<String>,
    base_url: Option<String>,
    timeout_sec: Option<u64>,
    max_tokens: Option<u64>,
    temperature: Option<f64>,
    reasoning_effort: Option<String>,
    extra_headers: BTreeMap<String, String>,
}

fn non_empty(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn env_non_empty(name: &str) -> Option<String> {
    non_empty(env::var(name).ok())
}

fn env_u64(name: &str) -> Option<u64> {
    env_non_empty(name).and_then(|v| v.trim().parse::<u64>().ok())
}

fn env_f64(name: &str) -> Option<f64> {
    env_non_empty(name).and_then(|v| v.trim().parse::<f64>().ok())
}

fn merge(base: &mut Layer, overlay: &Layer) {
    if overlay.provider.is_some() {
        base.provider = overlay.provider.clone();
    }
    if overlay.model.is_some() {
        base.model = overlay.model.clone();
    }
    if overlay.api_key.is_some() {
        base.api_key = overlay.api_key.clone();
    }
    if overlay.base_url.is_some() {
        base.base_url = overlay.base_url.clone();
    }
    if overlay.timeout_sec.is_some() {
        base.timeout_sec = overlay.timeout_sec;
    }
    if overlay.max_tokens.is_some() {
        base.max_tokens = overlay.max_tokens;
    }
    if overlay.temperature.is_some() {
        base.temperature = overlay.temperature;
    }
    if overlay.reasoning_effort.is_some() {
        base.reasoning_effort = overlay.reasoning_effort.clone();
    }
    for (k, v) in &overlay.extra_headers {
        base.extra_headers.insert(k.clone(), v.clone());
    }
}

fn table_to_layer(tbl: &toml::Value) -> Layer {
    let mut layer = Layer::default();
    let Some(t) = tbl.as_table() else { return layer };
    layer.provider = non_empty(t.get("provider").and_then(|v| v.as_str()).map(String::from));
    layer.model = non_empty(t.get("model").and_then(|v| v.as_str()).map(String::from));
    layer.api_key = non_empty(t.get("api_key").and_then(|v| v.as_str()).map(String::from));
    layer.base_url = non_empty(t.get("base_url").and_then(|v| v.as_str()).map(String::from));
    layer.timeout_sec = t.get("timeout_sec").and_then(|v| v.as_integer()).map(|v| v as u64);
    layer.max_tokens = t.get("max_tokens").and_then(|v| v.as_integer()).map(|v| v as u64);
    layer.temperature = t.get("temperature").and_then(|v| v.as_float().or_else(|| v.as_integer().map(|i| i as f64)));
    layer.reasoning_effort = non_empty(
        t.get("reasoning_effort")
            .and_then(|v| v.as_str())
            .map(String::from),
    );
    if let Some(headers) = t.get("extra_headers").and_then(|v| v.as_table()) {
        for (k, v) in headers {
            if let Some(s) = v.as_str() {
                layer.extra_headers.insert(k.clone(), s.to_string());
            }
        }
    }
    layer
}

fn env_layer(prefix: &str, include_timeout: bool) -> Layer {
    Layer {
        provider: env_non_empty(&format!("{}PROVIDER", prefix)),
        model: env_non_empty(&format!("{}MODEL", prefix)),
        api_key: env_non_empty(&format!("{}API_KEY", prefix)),
        base_url: env_non_empty(&format!("{}BASE_URL", prefix)),
        timeout_sec: if include_timeout { env_u64(&format!("{}TIMEOUT_SEC", prefix)) } else { None },
        max_tokens: env_u64(&format!("{}MAX_TOKENS", prefix)),
        temperature: env_f64(&format!("{}TEMPERATURE", prefix)),
        reasoning_effort: env_non_empty(&format!("{}REASONING_EFFORT", prefix)),
        extra_headers: BTreeMap::new(),
    }
}

fn role_env_key(role: &str) -> String {
    let mut out = String::new();
    for c in role.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    out
}

fn is_local_url(url: &str) -> bool {
    let rest = url
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(url);
    let host_port = rest.split('/').next().unwrap_or("");
    let host = if host_port.starts_with('[') {
        host_port
            .split_once(']')
            .map(|(h, _)| format!("{}]", h))
            .unwrap_or_else(|| host_port.to_string())
    } else {
        host_port.split(':').next().unwrap_or("").to_string()
    };
    matches!(
        host.trim_matches(['[', ']']).to_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1"
    )
}

pub fn resolve_llm_profile(
    toml_root: Option<&toml::Value>,
    role: Option<&str>,
    overrides: &LlmOverrides,
) -> Result<LlmProfile, HarnessError> {
    let mut merged = Layer::default();

    if let Some(root) = toml_root {
        let llm = root.get("llm").unwrap_or(root);
        merge(&mut merged, &table_to_layer(llm));
        if let Some(role_name) = role {
            if let Some(rt) = llm
                .get("roles")
                .and_then(|v| v.as_table())
                .and_then(|roles| roles.get(role_name))
            {
                merge(&mut merged, &table_to_layer(rt));
            }
        }
    }

    merge(&mut merged, &env_layer("XA_LLM_", true));

    if let Some(role_name) = role {
        let prefix = format!("XA_LLM_ROLE_{}_", role_env_key(role_name));
        merge(&mut merged, &env_layer(&prefix, true));
    }

    let ov = Layer {
        provider: non_empty(overrides.provider.clone()),
        model: non_empty(overrides.model.clone()),
        api_key: non_empty(overrides.api_key.clone()),
        base_url: non_empty(overrides.base_url.clone()),
        timeout_sec: overrides.timeout_sec,
        max_tokens: overrides.max_tokens,
        temperature: overrides.temperature,
        reasoning_effort: non_empty(overrides.reasoning_effort.clone()),
        extra_headers: overrides.extra_headers.clone(),
    };
    merge(&mut merged, &ov);

    let provider = match merged.provider.as_deref() {
        Some(p) => LlmProvider::parse(p)?,
        None => LlmProvider::OpenAi,
    };

    let model = merged.model.unwrap_or_default();
    let base_url = merged
        .base_url
        .unwrap_or_else(|| provider.default_base_url().to_string());
    let mut api_key = merged.api_key.unwrap_or_default();
    if api_key.is_empty() {
        api_key = match provider {
            LlmProvider::OpenAi => env_non_empty("OPENAI_API_KEY").unwrap_or_default(),
            LlmProvider::Anthropic => env_non_empty("ANTHROPIC_API_KEY").unwrap_or_default(),
        };
    }

    if !is_local_url(&base_url) {
        if api_key.is_empty() {
            return Err(HarnessError::gate(
                "llm.config",
                "llm.missing_config",
                format!("missing api_key for provider {}", provider.as_str()),
            ));
        }
        if model.is_empty() {
            return Err(HarnessError::gate(
                "llm.config",
                "llm.missing_config",
                format!("missing model for provider {}", provider.as_str()),
            ));
        }
    }

    Ok(LlmProfile {
        provider,
        model,
        api_key,
        base_url,
        timeout_sec: merged.timeout_sec.unwrap_or(120),
        max_tokens: merged.max_tokens.unwrap_or(4096),
        temperature: merged.temperature.or(Some(0.0)),
        reasoning_effort: merged.reasoning_effort,
        extra_headers: merged.extra_headers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn clear_env() {
        for key in [
            "XA_LLM_PROVIDER", "XA_LLM_MODEL", "XA_LLM_BASE_URL", "XA_LLM_API_KEY",
            "XA_LLM_REASONING_EFFORT", "XA_LLM_TIMEOUT_SEC", "XA_LLM_MAX_TOKENS",
            "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
            "XA_LLM_ROLE_ORCHESTRATOR_MODEL", "XA_LLM_ROLE_ORCHESTRATOR_PROVIDER",
            "XA_LLM_ROLE_ORCHESTRATOR_API_KEY", "XA_LLM_ROLE_ORCHESTRATOR_BASE_URL",
        ] {
            env::remove_var(key);
        }
    }

    #[test]
    fn precedence_and_role_override() {
        let _g = ENV_LOCK.lock().unwrap();
        clear_env();
        let toml_val: toml::Value = r#"
[llm]
provider = "openai"
model = "toml-model"
base_url = "https://example.invalid/v1"
api_key = "toml-key"
max_tokens = 1000

[llm.roles.orchestrator]
model = "role-model"
max_tokens = 2000
"#
        .parse()
        .unwrap();

        let p = resolve_llm_profile(Some(&toml_val), Some("orchestrator"), &LlmOverrides::default()).unwrap();
        assert_eq!(p.model, "role-model");
        assert_eq!(p.max_tokens, 2000);
        assert_eq!(p.api_key, "toml-key");

        env::set_var("XA_LLM_ROLE_ORCHESTRATOR_MODEL", "env-role-model");
        env::set_var("XA_LLM_MODEL", "env-global-model");
        let p = resolve_llm_profile(Some(&toml_val), Some("orchestrator"), &LlmOverrides::default()).unwrap();
        assert_eq!(p.model, "env-role-model");

        let ov = LlmOverrides { model: Some("override-model".into()), ..Default::default() };
        let p = resolve_llm_profile(Some(&toml_val), Some("orchestrator"), &ov).unwrap();
        assert_eq!(p.model, "override-model");
        clear_env();
    }

    #[test]
    fn localhost_allows_empty_key_remote_requires_key() {
        let _g = ENV_LOCK.lock().unwrap();
        clear_env();
        let ov = LlmOverrides {
            base_url: Some("http://127.0.0.1:11434/v1".into()),
            model: Some("llama3".into()),
            ..Default::default()
        };
        let p = resolve_llm_profile(None, None, &ov).unwrap();
        assert_eq!(p.api_key, "");
        assert_eq!(p.provider, LlmProvider::OpenAi);

        let ov = LlmOverrides {
            base_url: Some("http://[::1]:8080/v1".into()),
            model: Some("m".into()),
            ..Default::default()
        };
        assert!(resolve_llm_profile(None, None, &ov).is_ok());

        let ov = LlmOverrides {
            base_url: Some("https://api.openai.com/v1".into()),
            model: Some("gpt".into()),
            ..Default::default()
        };
        let err = resolve_llm_profile(None, None, &ov).unwrap_err();
        assert_eq!(err.code, "llm.missing_config");
        assert_eq!(err.gate.as_deref(), Some("llm.config"));

        let ov = LlmOverrides {
            provider: Some("anthropic".into()),
            base_url: Some("https://api.anthropic.com".into()),
            model: Some("claude".into()),
            api_key: Some("sk-ant".into()),
            reasoning_effort: None,
            ..Default::default()
        };
        let p = resolve_llm_profile(None, Some("verifier"), &ov).unwrap();
        assert_eq!(p.provider, LlmProvider::Anthropic);
        assert!(p.reasoning_effort.is_none());
        clear_env();
    }
}
