use crate::error::HarnessError;
use crate::sandbox;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SYNTAX_TIMEOUT: Duration = Duration::from_secs(15);
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyntaxCheckResult {
    pub status: String,
    pub compiler: Option<String>,
    pub argv: Vec<String>,
    pub exit_code: Option<i32>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReimplCheckResult {
    pub path: String,
    pub meta_path: String,
    pub language: String,
    pub target: Option<String>,
    pub completeness: String,
    pub is_fallback: bool,
    pub metadata_ok: bool,
    pub missing_fields: Vec<String>,
    pub sha256: String,
    pub bytes: usize,
    pub syntax_check: SyntaxCheckResult,
    pub checked_at: String,
}

enum SpawnOutcome {
    Exited { code: i32, output: String },
    TimedOut,
    NotFound,
    SpawnError(String),
}

fn strip_comment_prefix(line: &str) -> &str {
    let mut s = line.trim_start();
    loop {
        let before = s;
        if let Some(r) = s.strip_prefix("//") {
            s = r.trim_start();
        } else if let Some(r) = s.strip_prefix("/*") {
            s = r.trim_start();
        } else if let Some(r) = s.strip_prefix('*') {
            s = r.trim_start();
        } else if let Some(r) = s.strip_prefix('#') {
            s = r.trim_start();
        }
        if s == before {
            break;
        }
    }
    s.trim_end().trim_end_matches("*/").trim_end()
}

fn parse_header(lines: &[&str]) -> (Option<String>, Option<String>, Option<String>) {
    let mut target = None;
    let mut language = None;
    let mut status = None;
    for line in lines.iter().take(40) {
        let cleaned = strip_comment_prefix(line);
        let Some((key, value)) = cleaned.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key.as_str() {
            "target" if target.is_none() => target = Some(value.to_string()),
            "language" if language.is_none() => language = Some(value.to_ascii_lowercase()),
            "status" if status.is_none() => status = Some(value.to_ascii_lowercase()),
            _ => {}
        }
    }
    (target, language, status)
}

fn extension_language(path: &Path) -> Option<String> {
    let ext = path.extension().and_then(|e| e.to_str())?.to_ascii_lowercase();
    let lang = match ext.as_str() {
        "c" | "h" => "c",
        "cc" | "cpp" | "cxx" | "hpp" | "hh" => "cpp",
        "py" => "python",
        "rs" => "rust",
        "js" | "mjs" => "javascript",
        "ts" => "typescript",
        "go" => "go",
        "java" => "java",
        "cs" => "csharp",
        _ => return None,
    };
    Some(lang.to_string())
}

fn unique_temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("xa-reimpl-{}-{}-{}", std::process::id(), nanos, seq))
}

fn run_candidate(
    argv: &[String],
    envs: &[(&str, String)],
    temp_dir: &Path,
    tag: &str,
) -> SpawnOutcome {
    let out_path = temp_dir.join(format!("{}.out", tag));
    let err_path = temp_dir.join(format!("{}.err", tag));
    let out_file = match fs::File::create(&out_path) {
        Ok(f) => f,
        Err(e) => return SpawnOutcome::SpawnError(format!("cannot create output file: {}", e)),
    };
    let err_file = match fs::File::create(&err_path) {
        Ok(f) => f,
        Err(e) => return SpawnOutcome::SpawnError(format!("cannot create error file: {}", e)),
    };
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::from(out_file));
    cmd.stderr(Stdio::from(err_file));
    for (key, value) in envs {
        cmd.env(key, value);
    }
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) if e.kind() == ErrorKind::NotFound => return SpawnOutcome::NotFound,
        Err(e) => return SpawnOutcome::SpawnError(e.to_string()),
    };
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if started.elapsed() >= SYNTAX_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return SpawnOutcome::SpawnError(e.to_string());
            }
        }
    };
    let Some(status) = status else {
        return SpawnOutcome::TimedOut;
    };
    let stdout = fs::read(&out_path)
        .map(|b| String::from_utf8_lossy(&b).to_string())
        .unwrap_or_default();
    let stderr = fs::read(&err_path)
        .map(|b| String::from_utf8_lossy(&b).to_string())
        .unwrap_or_default();
    let mut combined = String::new();
    if !stderr.trim().is_empty() {
        combined.push_str(stderr.trim_end());
    }
    if !stdout.trim().is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(stdout.trim_end());
    }
    SpawnOutcome::Exited {
        code: status.code().unwrap_or(-1),
        output: combined,
    }
}

fn run_syntax_check(language: &str, abs_path: &Path) -> SyntaxCheckResult {
    let unsupported = |detail: String| SyntaxCheckResult {
        status: "not_run".into(),
        compiler: None,
        argv: Vec::new(),
        exit_code: None,
        detail,
    };
    let (candidates, extra_args, envs, tag): (
        Vec<&str>,
        Vec<String>,
        Vec<(&str, String)>,
        &str,
    ) = match language {
        "c" => (
            vec!["gcc", "clang"],
            vec!["-fsyntax-only".into(), "-x".into(), "c".into()],
            Vec::new(),
            "c",
        ),
        "cpp" => (
            vec!["g++", "clang++"],
            vec!["-fsyntax-only".into(), "-x".into(), "c++".into()],
            Vec::new(),
            "cpp",
        ),
        "python" => (
            vec!["python", "python3"],
            Vec::new(),
            Vec::new(),
            "python",
        ),
        "rust" => (
            vec!["rustc"],
            vec!["--crate-type".into(), "lib".into(), "--emit=metadata".into()],
            Vec::new(),
            "rust",
        ),
        "javascript" => (vec!["node"], vec!["--check".into()], Vec::new(), "js"),
        _ => {
            return unsupported(format!(
                "syntax checker unavailable for language {}",
                language
            ))
        }
    };

    let temp_dir = unique_temp_dir();
    if let Err(e) = fs::create_dir_all(&temp_dir) {
        return SyntaxCheckResult {
            status: "fail".into(),
            compiler: None,
            argv: Vec::new(),
            exit_code: None,
            detail: format!("cannot create temp dir: {}", e),
        };
    }
    let path_str = abs_path.to_string_lossy().to_string();
    let mut envs_owned = envs;
    envs_owned.push((
        "PYTHONPYCACHEPREFIX",
        temp_dir.to_string_lossy().to_string(),
    ));

    let mut result: Option<SyntaxCheckResult> = None;
    for (idx, binary) in candidates.iter().enumerate() {
        let mut argv: Vec<String> = vec![(*binary).to_string()];
        argv.extend(extra_args.iter().cloned());
        if language == "python" {
            argv.push("-m".into());
            argv.push("py_compile".into());
        } else if language == "rust" {
            argv.push("--out-dir".into());
            argv.push(temp_dir.to_string_lossy().to_string());
        }
        argv.push(path_str.clone());
        let outcome = run_candidate(&argv, &envs_owned, &temp_dir, &format!("{}-{}", tag, idx));
        match outcome {
            SpawnOutcome::NotFound => continue,
            SpawnOutcome::TimedOut => {
                result = Some(SyntaxCheckResult {
                    status: "fail".into(),
                    compiler: Some((*binary).to_string()),
                    argv,
                    exit_code: None,
                    detail: "syntax check timed out after 15s".into(),
                });
                break;
            }
            SpawnOutcome::SpawnError(msg) => {
                result = Some(SyntaxCheckResult {
                    status: "fail".into(),
                    compiler: Some((*binary).to_string()),
                    argv,
                    exit_code: None,
                    detail: format!("syntax checker failed to start: {}", msg),
                });
                break;
            }
            SpawnOutcome::Exited { code, output } => {
                if code == 0 {
                    result = Some(SyntaxCheckResult {
                        status: "pass".into(),
                        compiler: Some((*binary).to_string()),
                        argv,
                        exit_code: Some(0),
                        detail: "ok".into(),
                    });
                } else {
                    let detail = if output.trim().is_empty() {
                        format!("syntax checker exited with code {}", code)
                    } else {
                        output.chars().take(2000).collect::<String>()
                    };
                    result = Some(SyntaxCheckResult {
                        status: "fail".into(),
                        compiler: Some((*binary).to_string()),
                        argv,
                        exit_code: Some(code),
                        detail,
                    });
                }
                break;
            }
        }
    }
    let _ = fs::remove_dir_all(&temp_dir);
    result.unwrap_or_else(|| {
        unsupported(format!(
            "syntax checker unavailable for language {}",
            language
        ))
    })
}

pub fn check_artifact(
    ws_root: &Path,
    rel_path: &str,
    target_hint: Option<&str>,
    language_hint: Option<&str>,
) -> Result<ReimplCheckResult, HarnessError> {
    let abs_path = sandbox::ensure_artifact_under(ws_root, rel_path)?;
    if !abs_path.is_file() {
        return Err(HarnessError::new(
            "artifact.missing",
            format!("not a file: {}", rel_path),
        ));
    }
    let data = fs::read(&abs_path).map_err(|e| {
        HarnessError::new(
            "artifact.unreadable",
            format!("cannot read {}: {}", rel_path, e),
        )
    })?;
    let text = String::from_utf8(data).map_err(|e| {
        HarnessError::new(
            "artifact.unreadable",
            format!("artifact is not valid UTF-8: {}", e),
        )
    })?;
    let bytes = text.len();
    let sha256 = sandbox::sha256_bytes(text.as_bytes());
    let lines: Vec<&str> = text.lines().collect();
    let (header_target, header_language, header_status) = parse_header(&lines);
    let hint_lang = language_hint
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let language = hint_lang
        .or(header_language)
        .or_else(|| extension_language(Path::new(rel_path)))
        .unwrap_or_else(|| "unknown".into());
    let target = header_target.or_else(|| {
        target_hint
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    });
    let is_fallback = text.contains("PARTIAL HARNESS FALLBACK");
    let upper = text.to_ascii_uppercase();
    let partial_marker = ["WORK-IN-PROGRESS", "PARTIAL", "INCOMPLETE", "TODO"]
        .iter()
        .any(|m| upper.contains(m));
    let partial_status = matches!(header_status.as_deref(), Some("partial") | Some("wip"));
    let completeness = if is_fallback {
        "fallback"
    } else if partial_marker || partial_status {
        "partial"
    } else {
        "complete"
    };
    let mut missing_fields = Vec::new();
    if target.is_none() {
        missing_fields.push("target".to_string());
    }
    if language == "unknown" {
        missing_fields.push("language".to_string());
    }
    let metadata_ok = missing_fields.is_empty() && !is_fallback;
    let syntax_check = run_syntax_check(&language, &abs_path);
    let stem = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("artifact");
    let meta_rel = format!("artifacts/reimpl/{}.meta.json", sandbox::safe_name(stem));
    let result = ReimplCheckResult {
        path: rel_path.replace('\\', "/"),
        meta_path: meta_rel.clone(),
        language,
        target,
        completeness: completeness.to_string(),
        is_fallback,
        metadata_ok,
        missing_fields,
        sha256,
        bytes,
        syntax_check,
        checked_at: sandbox::now_iso(),
    };
    let meta_abs = sandbox::ensure_artifact_under(ws_root, &meta_rel)?;
    let mut payload = serde_json::to_string_pretty(&result)?;
    payload.push('\n');
    sandbox::write_bytes_atomic(&meta_abs, payload.as_bytes())?;
    Ok(result)
}

pub fn load_workspace_checks(ws_root: &Path) -> Vec<ReimplCheckResult> {
    let dir = ws_root.join("artifacts").join("reimpl");
    let read = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(_) => return Vec::new(),
    };
    let mut files: Vec<PathBuf> = read
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| {
            path.is_file()
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.ends_with(".meta.json"))
                    .unwrap_or(false)
        })
        .collect();
    files.sort();
    let mut checks: Vec<ReimplCheckResult> = files
        .into_iter()
        .filter_map(|path| {
            let text = fs::read_to_string(&path).ok()?;
            serde_json::from_str::<ReimplCheckResult>(&text).ok()
        })
        .collect();
    checks.sort_by(|a, b| a.path.cmp(&b.path).then(a.meta_path.cmp(&b.meta_path)));
    checks
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    fn temp_ws(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xa_reimpl_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("artifacts/reimpl")).unwrap();
        dir
    }

    fn has_cmd(name: &str) -> bool {
        Command::new(name)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    }

    #[test]
    fn checks_headers_and_writes_sidecar() {
        let ws = temp_ws("headers");
        let content = "// target: sub_401000\n// language: c\n// status: partial\n// limits: unwind missing\nint f(void) { return 1; }\n";
        let path = ws.join("artifacts/reimpl/entry.c");
        fs::write(&path, content).unwrap();
        let result = check_artifact(&ws, "artifacts/reimpl/entry.c", None, None).unwrap();
        assert_eq!(result.path, "artifacts/reimpl/entry.c");
        assert_eq!(result.target.as_deref(), Some("sub_401000"));
        assert_eq!(result.language, "c");
        assert_eq!(result.completeness, "partial");
        assert!(!result.is_fallback);
        assert!(result.metadata_ok);
        assert!(result.missing_fields.is_empty());
        assert_eq!(result.bytes, content.len());
        assert_eq!(result.sha256, sandbox::sha256_bytes(content.as_bytes()));
        assert_eq!(result.meta_path, "artifacts/reimpl/entry.meta.json");
        let meta_path = ws.join(&result.meta_path);
        assert!(meta_path.is_file());
        let saved: ReimplCheckResult =
            serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
        assert_eq!(saved.path, result.path);
        assert_eq!(saved.sha256, result.sha256);
        let loaded = load_workspace_checks(&ws);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].path, "artifacts/reimpl/entry.c");
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn syntax_check_c_pass_and_fail() {
        if !has_cmd("gcc") && !has_cmd("clang") {
            return;
        }
        let ws = temp_ws("c_syntax");
        fs::write(
            ws.join("artifacts/reimpl/ok.c"),
            "// target: ok_fn\n// language: c\n// status: complete\nint ok_fn(void) { return 1; }\n",
        )
        .unwrap();
        let ok = check_artifact(&ws, "artifacts/reimpl/ok.c", None, None).unwrap();
        assert_eq!(ok.syntax_check.status, "pass");
        assert!(ok.syntax_check.compiler.is_some());
        assert_eq!(ok.syntax_check.exit_code, Some(0));
        assert_eq!(ok.syntax_check.detail, "ok");

        fs::write(
            ws.join("artifacts/reimpl/bad.c"),
            "// target: bad_fn\n// language: c\n// status: complete\nint bad_fn(void) { this is not valid c; }\n",
        )
        .unwrap();
        let bad = check_artifact(&ws, "artifacts/reimpl/bad.c", None, None).unwrap();
        assert_eq!(bad.syntax_check.status, "fail");
        assert!(bad.syntax_check.compiler.is_some());
        assert_ne!(bad.syntax_check.exit_code, Some(0));
        assert!(bad.syntax_check.detail.len() <= 2000);
        assert!(!bad.syntax_check.detail.is_empty());
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn syntax_check_python_pass_and_fail() {
        if !has_cmd("python") && !has_cmd("python3") {
            return;
        }
        let ws = temp_ws("py_syntax");
        fs::write(
            ws.join("artifacts/reimpl/ok.py"),
            "# target: main\n# language: python\n# status: complete\nvalue = 1\n",
        )
        .unwrap();
        let ok = check_artifact(&ws, "artifacts/reimpl/ok.py", None, None).unwrap();
        assert_eq!(ok.syntax_check.status, "pass");
        assert_eq!(ok.syntax_check.detail, "ok");

        fs::write(
            ws.join("artifacts/reimpl/bad.py"),
            "# target: main\n# language: python\n# status: complete\ndef broken(:\n",
        )
        .unwrap();
        let bad = check_artifact(&ws, "artifacts/reimpl/bad.py", None, None).unwrap();
        assert_eq!(bad.syntax_check.status, "fail");
        assert!(!bad.syntax_check.detail.is_empty());
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn unsupported_language_and_missing_metadata_are_not_run() {
        let ws = temp_ws("not_run");
        fs::write(
            ws.join("artifacts/reimpl/sample.cobol"),
            "* target: main\n* language: cobol\n* status: complete\nDISPLAY 1.\n",
        )
        .unwrap();
        let cobol = check_artifact(&ws, "artifacts/reimpl/sample.cobol", None, None).unwrap();
        assert_eq!(cobol.syntax_check.status, "not_run");
        assert!(cobol.syntax_check.compiler.is_none());
        assert!(cobol.syntax_check.argv.is_empty());
        assert!(cobol
            .syntax_check
            .detail
            .contains("syntax checker unavailable for language cobol"));

        fs::write(ws.join("artifacts/reimpl/no_meta.txt"), "int x = 1;\n").unwrap();
        let missing = check_artifact(&ws, "artifacts/reimpl/no_meta.txt", None, None).unwrap();
        assert_eq!(missing.language, "unknown");
        assert!(missing.target.is_none());
        assert!(!missing.metadata_ok);
        assert_eq!(missing.missing_fields, vec!["target", "language"]);
        assert_eq!(missing.syntax_check.status, "not_run");

        let hinted = check_artifact(
            &ws,
            "artifacts/reimpl/no_meta.txt",
            Some("hint_fn"),
            Some("cobol"),
        )
        .unwrap();
        assert_eq!(hinted.target.as_deref(), Some("hint_fn"));
        assert_eq!(hinted.language, "cobol");
        assert_eq!(hinted.missing_fields, Vec::<String>::new());
        assert!(hinted.metadata_ok);

        let err = check_artifact(&ws, "artifacts/reimpl/missing.c", None, None).unwrap_err();
        assert_eq!(err.code, "artifact.missing");
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn fallback_marker_and_sorted_workspace_checks() {
        let ws = temp_ws("fallback");
        fs::write(
            ws.join("artifacts/reimpl/two.txt"),
            "/* PARTIAL HARNESS FALLBACK (reimpl did not call write_artifact) */\n",
        )
        .unwrap();
        fs::write(
            ws.join("artifacts/reimpl/one.txt"),
            "// target: one\n// language: text\n// status: complete\n",
        )
        .unwrap();
        let fb = check_artifact(&ws, "artifacts/reimpl/two.txt", None, None).unwrap();
        assert!(fb.is_fallback);
        assert_eq!(fb.completeness, "fallback");
        assert!(!fb.metadata_ok);
        let one = check_artifact(&ws, "artifacts/reimpl/one.txt", None, None).unwrap();
        assert_eq!(one.language, "text");
        fs::write(ws.join("artifacts/reimpl/corrupt.meta.json"), "{bad").unwrap();
        let loaded = load_workspace_checks(&ws);
        let paths: Vec<String> = loaded.iter().map(|c| c.path.clone()).collect();
        assert_eq!(
            paths,
            vec![
                "artifacts/reimpl/one.txt".to_string(),
                "artifacts/reimpl/two.txt".to_string()
            ]
        );
        let _ = fs::remove_dir_all(&ws);
    }
}
