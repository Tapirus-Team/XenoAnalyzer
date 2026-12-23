use xa_harness::engine::{DialogTurn, DriverOptions, PolicyInit, SessionInit};
use xa_harness::protocol;

const VERSION: &str = "0.1.0";

fn usage() {
    println!(
        "xa-harness {}\n\nUSAGE:\n  xa-harness --version\n  xa-harness serve\n  xa-harness run --ws <workspace> [options]\n\nRUN OPTIONS:\n  --goal <text>\n  --messages <json-or-path>\n  --resume\n  --mode freehand|crew|solo\n  --profile <profile>\n  --session-id <id>\n  --model <model>\n  --provider openai|anthropic\n  --base-url <url>\n  --api-key <key>\n  --reasoning-effort <level>\n  --max-tokens-budget <n>\n  --max-wall-sec <n>\n  --max-steps <n>\n  --max-tool-calls <n>\n  --config <xenoanalyzer.toml>\n  --repo <repo-root>\n  --bootstrap\n  --no-bootstrap\n  --verify-findings\n  --no-verify\n  --no-verify-findings\n  --skip-capabilities\n  --hard-budget\n  --auto-compact\n  --no-auto-compact\n  --allow-decode-script\n  --allow-host-exec",
        VERSION
    );
}

fn take_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("{} requires a value", flag))
}

fn parse_messages_arg(raw: &str) -> Result<Vec<DialogTurn>, String> {
    let text = match std::fs::read_to_string(raw) {
        Ok(file_text) => file_text,
        Err(_) => raw.to_string(),
    };
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| format!("--messages must be JSON or a path to JSON: {}", e))?;
    let items = value
        .as_array()
        .or_else(|| value.get("messages").and_then(|v| v.as_array()))
        .ok_or_else(|| "--messages must be a JSON array of {role, content} turns or {\"messages\": [...]}".to_string())?;
    let mut turns = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let role = item
            .get("role")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !matches!(role.as_str(), "user" | "assistant" | "human" | "ai") {
            return Err(format!(
                "--messages[{}].role must be user or assistant, got {:?}",
                idx, role
            ));
        }
        let content = item
            .get("content")
            .or_else(|| item.get("text"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("--messages[{}].content must be a string", idx))?;
        turns.push(DialogTurn {
            role,
            content: content.to_string(),
        });
    }
    Ok(turns)
}

fn cmd_run(args: &[String]) -> Result<i32, String> {
    let mut ws: Option<String> = None;
    let mut goal: Option<String> = None;
    let mut messages: Option<Vec<DialogTurn>> = None;
    let mut resume = false;
    let mut mode: Option<String> = None;
    let mut profile: Option<String> = None;
    let mut session_id: Option<String> = None;
    let mut model: Option<String> = None;
    let mut provider: Option<String> = None;
    let mut base_url: Option<String> = None;
    let mut api_key: Option<String> = None;
    let mut reasoning_effort: Option<String> = None;
    let mut max_tokens_budget: Option<u64> = None;
    let mut max_wall_sec: Option<u64> = None;
    let mut max_steps: Option<usize> = None;
    let mut max_tool_calls: Option<usize> = None;
    let mut config_path: Option<String> = None;
    let mut repo_root: Option<String> = None;
    let mut bootstrap: Option<bool> = None;
    let mut verify = false;
    let mut verify_findings: Option<bool> = None;
    let mut skip_capabilities = false;
    let mut hard_budget: Option<bool> = None;
    let mut auto_compact: Option<bool> = None;
    let mut allow_decode_script = false;
    let mut allow_host_exec = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--ws" => ws = Some(take_value(args, &mut i, "--ws")?),
            "--goal" => goal = Some(take_value(args, &mut i, "--goal")?),
            "--messages" => messages = Some(parse_messages_arg(&take_value(args, &mut i, "--messages")?)?),
            "--resume" => resume = true,
            "--mode" => mode = Some(take_value(args, &mut i, "--mode")?),
            "--profile" => profile = Some(take_value(args, &mut i, "--profile")?),
            "--session-id" | "--session" => {
                session_id = Some(take_value(args, &mut i, "--session-id")?)
            }
            "--model" => model = Some(take_value(args, &mut i, "--model")?),
            "--provider" => provider = Some(take_value(args, &mut i, "--provider")?),
            "--base-url" => base_url = Some(take_value(args, &mut i, "--base-url")?),
            "--api-key" => api_key = Some(take_value(args, &mut i, "--api-key")?),
            "--reasoning-effort" => {
                reasoning_effort = Some(take_value(args, &mut i, "--reasoning-effort")?)
            }
            "--max-tokens-budget" => {
                let raw = take_value(args, &mut i, "--max-tokens-budget")?;
                max_tokens_budget = Some(raw.parse().map_err(|_| "invalid --max-tokens-budget".to_string())?);
            }
            "--max-wall-sec" => {
                let raw = take_value(args, &mut i, "--max-wall-sec")?;
                max_wall_sec = Some(raw.parse().map_err(|_| "invalid --max-wall-sec".to_string())?);
            }
            "--max-steps" => {
                let raw = take_value(args, &mut i, "--max-steps")?;
                max_steps = Some(raw.parse().map_err(|_| "invalid --max-steps".to_string())?);
            }
            "--max-tool-calls" => {
                let raw = take_value(args, &mut i, "--max-tool-calls")?;
                max_tool_calls = Some(raw.parse().map_err(|_| "invalid --max-tool-calls".to_string())?);
            }
            "--config" => config_path = Some(take_value(args, &mut i, "--config")?),
            "--repo" => repo_root = Some(take_value(args, &mut i, "--repo")?),
            "--bootstrap" => bootstrap = Some(true),
            "--no-bootstrap" => bootstrap = Some(false),
            "--verify" => verify = true,
            "--verify-findings" => verify_findings = Some(true),
            "--no-verify" | "--no-verify-findings" => verify_findings = Some(false),
            "--skip-capabilities" => skip_capabilities = true,
            "--hard-budget" => hard_budget = Some(true),
            "--auto-compact" => auto_compact = Some(true),
            "--no-auto-compact" => auto_compact = Some(false),
            "--allow-decode-script" => allow_decode_script = true,
            "--allow-host-exec" => allow_host_exec = true,
            other => return Err(format!("unknown option: {}", other)),
        }
        i += 1;
    }

    let ws = ws.ok_or_else(|| "run requires --ws <workspace>".to_string())?;
    let ws_path = std::path::PathBuf::from(&ws);
    let manifest = protocol::read_manifest_file(&ws_path).map_err(|e| format!("{}: {}", e.code, e.message))?;
    let repo = repo_root
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::current_exe().ok().and_then(|exe| exe.parent().and_then(|p| p.parent()).and_then(|p| p.parent()).map(|p| p.to_path_buf())))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")));
    let config_toml = config_path.or_else(|| {
        let default = repo.join("config").join("xenoanalyzer.toml");
        if default.is_file() {
            Some(default.to_string_lossy().to_string())
        } else {
            None
        }
    });
    let resolved_session = session_id.or_else(|| {
        if resume {
            manifest
                .pointer("/harness/last_session")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        } else {
            None
        }
    });
    let sid = match resolved_session {
        Some(id) => id,
        None if resume => {
            return Err("--resume requires --session-id or workspace manifest harness.last_session".to_string())
        }
        None => {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            format!(
                "ses-{}-{:06}",
                chrono::Local::now().format("%Y%m%d-%H%M%S"),
                nanos % 1_000_000
            )
        }
    };
    let init = SessionInit {
        kind: "session.init".into(),
        ws_root: ws_path.to_string_lossy().to_string(),
        session_id: sid,
        repo_root: Some(repo.to_string_lossy().to_string()),
        config_toml_path: config_toml,
        policy: PolicyInit {
            allow_host_exec,
            max_steps,
            allow_decode_script,
        },
        driver_options: DriverOptions {
            goal,
            messages,
            resume,
            mode,
            profile,
            baseline: None,
            verify: Some(verify),
            bootstrap,
            verify_findings,
            skip_capabilities,
            model,
            provider,
            base_url,
            api_key,
            reasoning_effort,
            max_tokens_budget,
            max_wall_sec,
            max_steps,
            max_tool_calls,
            hard_budget,
            auto_compact,
            interactive: None,
        },
        manifest,
        catalog_summary: serde_json::json!({}),
    };
    match protocol::run_cli_session(init) {
        Ok(outcome) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&outcome).unwrap_or_else(|_| "{}".into())
            );
            Ok(if outcome.failed { 1 } else { 0 })
        }
        Err(e) => {
            println!("{}", serde_json::to_string_pretty(&e.to_json_value()).unwrap_or_else(|_| "{}".into()));
            Ok(1)
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "--version" | "version") {
        println!("xa-harness {}", VERSION);
        return;
    }
    let code = match args[0].as_str() {
        "serve" => match protocol::serve() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("xa-harness serve error: {}", e);
                1
            }
        },
        "run" => match cmd_run(&args[1..]) {
            Ok(code) => code,
            Err(msg) => {
                eprintln!("xa-harness run error: {}", msg);
                1
            }
        },
        "help" | "-h" | "--help" => {
            usage();
            0
        }
        other => {
            eprintln!("xa-harness: unknown command {}", other);
            usage();
            2
        }
    };
    std::process::exit(code);
}
