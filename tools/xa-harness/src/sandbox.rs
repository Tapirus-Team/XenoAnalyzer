use crate::error::HarnessError;
use chrono::{Local, SecondsFormat};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};

const COPY_CHUNK: usize = 1024 * 1024;
pub const MAX_ARTIFACT_ENTRIES: usize = 500;
pub const MAX_READ_LIMIT: usize = 65_536;
pub const MAX_WRITE_LIMIT: usize = 4 * 1024 * 1024;
pub const MAX_GREP_FILE_BYTES: u64 = 200 * 1024 * 1024;
pub const MAX_GREP_MATCHES: usize = 500;
const MAX_GREP_FILES: usize = 500;
const GREP_SNIFF_BYTES: usize = 8192;
const MAX_GREP_LINE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactEntry {
    pub path: String,
    pub size: u64,
    pub sha256_12: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactListing {
    pub entries: Vec<ArtifactEntry>,
    pub truncated: bool,
}

pub fn safe_name(name: &str) -> String {
    let out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "artifact".into()
    } else {
        out
    }
}

fn plain_path(path: &Path) -> String {
    let s = path.to_string_lossy().to_string();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{}", rest);
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        return rest.to_string();
    }
    s
}

#[cfg(windows)]
fn norm_key(s: &str) -> String {
    s.replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

#[cfg(not(windows))]
fn norm_key(s: &str) -> String {
    s.trim_end_matches('/').to_string()
}

fn within(child: &str, parent: &str) -> bool {
    let c = norm_key(child);
    let p = norm_key(parent);
    if c == p {
        return true;
    }
    let sep = if cfg!(windows) { '\\' } else { '/' };
    let with_sep = if p.ends_with(sep) { p } else { format!("{}{}", p, sep) };
    c.starts_with(&with_sep)
}

fn reject_rel(path: &str) -> Result<(), HarnessError> {
    if path.is_empty() {
        return Err(HarnessError::new("path.escape", "empty path"));
    }
    let p = Path::new(path);
    if p.is_absolute() || path.starts_with('/') || path.starts_with('\\') || path.contains("://") {
        return Err(HarnessError::new("path.escape", format!("absolute path: {}", path)));
    }
    if path.len() >= 2 && path.as_bytes()[1] == b':' {
        return Err(HarnessError::new("path.escape", format!("drive-qualified path: {}", path)));
    }
    for seg in path.split(['/', '\\']) {
        if seg == ".." {
            return Err(HarnessError::new("path.escape", format!("parent segment: {}", path)));
        }
        if seg.contains(':') {
            return Err(HarnessError::new("path.escape", format!("stream or colon segment: {}", path)));
        }
    }
    Ok(())
}

fn resolve_with_missing(base: &Path, rel: &Path) -> Result<PathBuf, HarnessError> {
    let mut existing = rel.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        let candidate = base.join(&existing);
        if candidate.exists() {
            let mut resolved = fs::canonicalize(&candidate).map_err(HarnessError::from)?;
            for part in tail.iter().rev() {
                resolved.push(part);
            }
            return Ok(resolved);
        }
        match existing.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                existing = existing
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_default();
            }
            None => {
                let mut resolved = fs::canonicalize(base).map_err(HarnessError::from)?;
                for part in tail.iter().rev() {
                    resolved.push(part);
                }
                return Ok(resolved);
            }
        }
    }
}

pub fn ensure_under(ws_root: &Path, rel_or_path: &str) -> Result<PathBuf, HarnessError> {
    reject_rel(rel_or_path)?;
    let root = fs::canonicalize(ws_root)
        .map_err(|e| HarnessError::new("path.escape", format!("workspace root unavailable: {}", e)))?;
    let rel = Path::new(rel_or_path);
    for comp in rel.components() {
        if let Component::ParentDir = comp {
            return Err(HarnessError::new("path.escape", format!("path outside workspace: {}", rel_or_path)));
        }
    }
    let joined = root.join(rel);
    let resolved = if joined.exists() {
        fs::canonicalize(&joined).map_err(HarnessError::from)?
    } else {
        resolve_with_missing(&root, rel)?
    };
    let resolved_s = plain_path(&resolved);
    let root_s = plain_path(&root);
    if !within(&resolved_s, &root_s) {
        return Err(HarnessError::new("path.escape", format!("path outside workspace: {}", rel_or_path)));
    }
    Ok(PathBuf::from(resolved_s))
}

pub fn ensure_artifact_under(ws_root: &Path, rel_or_path: &str) -> Result<PathBuf, HarnessError> {
    let resolved = ensure_under(ws_root, rel_or_path)?;
    let root = fs::canonicalize(ws_root).map_err(HarnessError::from)?;
    let resolved_s = plain_path(&resolved);
    let allowed = ["artifacts", "reports"].iter().any(|sub| {
        let dir = root.join(sub);
        let dir = if dir.exists() {
            fs::canonicalize(&dir).unwrap_or(dir)
        } else {
            dir
        };
        within(&resolved_s, &plain_path(&dir))
    });
    if !allowed {
        return Err(HarnessError::new(
            "path.escape",
            format!("artifact path must stay under artifacts/ or reports/: {}", rel_or_path),
        ));
    }
    Ok(PathBuf::from(resolved_s))
}

pub fn ensure_mutable_artifact_under(
    ws_root: &Path,
    rel_or_path: &str,
) -> Result<PathBuf, HarnessError> {
    let resolved = ensure_artifact_under(ws_root, rel_or_path)?;
    let root = fs::canonicalize(ws_root).map_err(HarnessError::from)?;
    let resolved_s = plain_path(&resolved);
    let root_s = plain_path(&root);
    let rel = resolved_s
        .strip_prefix(&root_s)
        .unwrap_or(&resolved_s)
        .trim_start_matches(['/', '\\'])
        .replace('\\', "/");
    let rel_check = if cfg!(windows) {
        rel.to_lowercase()
    } else {
        rel.clone()
    };
    if rel_check == "artifacts/harness" || rel_check.starts_with("artifacts/harness/") {
        return Err(HarnessError::new(
            "path.protected",
            format!("refusing to mutate harness session internals: {}", rel_or_path),
        ));
    }
    Ok(PathBuf::from(resolved_s))
}

pub fn delete_artifact(ws_root: &Path, rel_path: &str) -> Result<Value, HarnessError> {
    let path = ensure_mutable_artifact_under(ws_root, rel_path)?;
    if !path.exists() {
        return Err(HarnessError::new(
            "artifact.missing",
            format!("not a file: {}", rel_path),
        ));
    }
    if path.is_dir() {
        return Err(HarnessError::new(
            "artifact.is_dir",
            format!("refusing to delete directory: {}", rel_path),
        ));
    }
    fs::remove_file(&path).map_err(HarnessError::from)?;
    Ok(json!({
        "ok": true,
        "path": rel_path.replace('\\', "/"),
        "deleted": true
    }))
}

pub fn move_artifact(
    ws_root: &Path,
    src_rel: &str,
    dst_rel: &str,
    overwrite: bool,
) -> Result<Value, HarnessError> {
    let src = ensure_mutable_artifact_under(ws_root, src_rel)?;
    let dst = ensure_mutable_artifact_under(ws_root, dst_rel)?;
    if !src.exists() {
        return Err(HarnessError::new(
            "artifact.missing",
            format!("not a file: {}", src_rel),
        ));
    }
    if src.is_dir() || dst.is_dir() {
        return Err(HarnessError::new(
            "artifact.is_dir",
            format!("refusing to move directory: {} -> {}", src_rel, dst_rel),
        ));
    }
    let bytes = fs::metadata(&src).map_err(HarnessError::from)?.len() as usize;
    let sha = sha256_file(&src)?;
    if src == dst {
        return Ok(json!({
            "ok": true,
            "from": src_rel.replace('\\', "/"),
            "to": dst_rel.replace('\\', "/"),
            "bytes": bytes,
            "sha256": sha
        }));
    }
    if dst.exists() && !overwrite {
        return Err(HarnessError::new(
            "artifact.exists",
            format!("destination exists: {}", dst_rel),
        ));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(HarnessError::from)?;
    }
    if dst.exists() {
        fs::remove_file(&dst).map_err(HarnessError::from)?;
    }
    if fs::rename(&src, &dst).is_err() {
        let data = fs::read(&src).map_err(HarnessError::from)?;
        write_bytes_atomic(&dst, &data)?;
        fs::remove_file(&src).map_err(HarnessError::from)?;
    }
    Ok(json!({
        "ok": true,
        "from": src_rel.replace('\\', "/"),
        "to": dst_rel.replace('\\', "/"),
        "bytes": bytes,
        "sha256": sha
    }))
}

pub fn write_binary_artifact(
    ws_root: &Path,
    rel_path: &str,
    data_base64: &str,
) -> Result<Value, HarnessError> {
    use base64::Engine;
    let path = ensure_mutable_artifact_under(ws_root, rel_path)?;
    if path.is_dir() {
        return Err(HarnessError::new(
            "artifact.is_dir",
            format!("not a file: {}", rel_path),
        ));
    }
    let data = base64::engine::general_purpose::STANDARD
        .decode(data_base64.trim())
        .map_err(|e| HarnessError::new("tool.bad_args", format!("invalid base64: {}", e)))?;
    if data.len() > MAX_WRITE_LIMIT {
        return Err(HarnessError::new(
            "artifact.too_large",
            format!("artifact exceeds {} bytes", MAX_WRITE_LIMIT),
        ));
    }
    let created = !path.exists();
    write_bytes_atomic(&path, &data)?;
    Ok(json!({
        "ok": true,
        "path": rel_path.replace('\\', "/"),
        "bytes": data.len(),
        "sha256": sha256_bytes(&data),
        "created": created
    }))
}

pub fn write_bytes_atomic(path: &Path, data: &[u8]) -> Result<(), HarnessError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(HarnessError::from)?;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let tmp = path.with_file_name(format!(".{}.{}.tmp", name, std::process::id()));
    fs::write(&tmp, data).map_err(HarnessError::from)?;
    if path.exists() {
        fs::remove_file(path).map_err(HarnessError::from)?;
    }
    fs::rename(&tmp, path).map_err(HarnessError::from)?;
    Ok(())
}

pub fn write_artifact(
    ws_root: &Path,
    rel_path: &str,
    content: &str,
    append: bool,
) -> Result<Value, HarnessError> {
    let path = ensure_artifact_under(ws_root, rel_path)?;
    if path.is_dir() {
        return Err(HarnessError::new(
            "artifact.is_dir",
            format!("not a file: {}", rel_path),
        ));
    }
    let created = !path.exists();
    let existing = if append && path.is_file() {
        fs::read(&path).map_err(HarnessError::from)?
    } else {
        Vec::new()
    };
    let bytes = content.as_bytes();
    if existing.len().saturating_add(bytes.len()) > MAX_WRITE_LIMIT {
        return Err(HarnessError::new(
            "artifact.too_large",
            format!("artifact exceeds {} bytes", MAX_WRITE_LIMIT),
        ));
    }
    let mut data = existing;
    data.extend_from_slice(bytes);
    write_bytes_atomic(&path, &data)?;
    Ok(json!({
        "ok": true,
        "path": rel_path.replace('\\', "/"),
        "bytes": data.len(),
        "sha256": sha256_bytes(&data),
        "created": created
    }))
}

pub fn edit_artifact(
    ws_root: &Path,
    rel_path: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Result<Value, HarnessError> {
    let path = ensure_artifact_under(ws_root, rel_path)?;
    if !path.is_file() {
        return Err(HarnessError::new(
            "artifact.missing",
            format!("not a file: {}", rel_path),
        ));
    }
    let text = fs::read_to_string(&path).map_err(HarnessError::from)?;
    let count = text.matches(old_string).count();
    if count == 0 {
        return Err(HarnessError::new(
            "artifact.not_found",
            "old_string was not found",
        ));
    }
    if count > 1 && !replace_all {
        return Err(HarnessError::new(
            "artifact.ambiguous",
            format!("old_string matched {} times; set replace_all=true to replace all", count),
        ));
    }
    let updated = if replace_all {
        text.replace(old_string, new_string)
    } else {
        text.replacen(old_string, new_string, 1)
    };
    if updated.len() > MAX_WRITE_LIMIT {
        return Err(HarnessError::new(
            "artifact.too_large",
            format!("artifact exceeds {} bytes", MAX_WRITE_LIMIT),
        ));
    }
    write_bytes_atomic(&path, updated.as_bytes())?;
    Ok(json!({
        "ok": true,
        "path": rel_path.replace('\\', "/"),
        "bytes": updated.len(),
        "sha256": sha256_bytes(updated.as_bytes()),
        "replacements": if replace_all { count } else { 1 }
    }))
}

fn line_excerpt(line: &str, max_chars: usize) -> String {
    if line.chars().count() <= max_chars {
        line.to_string()
    } else {
        format!("{}...", line.chars().take(max_chars).collect::<String>())
    }
}

fn utf8_sniff_ok(bytes: &[u8]) -> bool {
    match std::str::from_utf8(bytes) {
        Ok(_) => true,
        Err(err) => err.error_len().is_none(),
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<(usize, bool)> {
    buf.clear();
    let mut ended_with_newline = false;
    loop {
        if buf.len() >= max_bytes {
            break;
        }
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        let remaining = max_bytes - buf.len();
        let take_limit = available.len().min(remaining);
        let search_slice = &available[..take_limit];
        if let Some(pos) = search_slice.iter().position(|&b| b == b'\n') {
            buf.extend_from_slice(&available[..=pos]);
            reader.consume(pos + 1);
            ended_with_newline = true;
            break;
        }
        buf.extend_from_slice(search_slice);
        let filled_max = take_limit < available.len();
        reader.consume(take_limit);
        if filled_max {
            break;
        }
    }
    Ok((buf.len(), ended_with_newline))
}

pub fn grep_artifacts(
    ws_root: &Path,
    pattern: &str,
    rel_path: Option<&str>,
    case_sensitive: bool,
    max_matches: usize,
) -> Result<Value, HarnessError> {
    let re = RegexBuilder::new(pattern)
        .case_insensitive(!case_sensitive)
        .build()
        .map_err(|e| HarnessError::new("tool.bad_args", format!("invalid regex: {}", e)))?;
    let limit = max_matches.clamp(1, MAX_GREP_MATCHES);
    let root = fs::canonicalize(ws_root).map_err(HarnessError::from)?;
    let root_s = plain_path(&root);
    let mut files = Vec::new();
    let mut truncated_files = false;
    if let Some(rel) = rel_path {
        let target = ensure_under(ws_root, rel)?;
        if target.is_file() {
            files.push(target);
        } else if target.is_dir() {
            walk_files(&root, &target, &mut files, MAX_GREP_FILES + 1);
        } else {
            return Err(HarnessError::new(
                "artifact.missing",
                format!("not a file or directory: {}", rel),
            ));
        }
    } else {
        for sub in ["artifacts", "reports"] {
            let dir = root.join(sub);
            if dir.is_dir() {
                walk_files(&root, &dir, &mut files, MAX_GREP_FILES + 1);
            }
        }
    }
    if files.len() > MAX_GREP_FILES {
        files.truncate(MAX_GREP_FILES);
        truncated_files = true;
    }

    let mut matches = Vec::new();
    let mut files_scanned = 0usize;
    let mut skipped_files = 0usize;
    let mut truncated_matches = false;
    'outer: for file in files {
        let canonical = match fs::canonicalize(&file) {
            Ok(p) => p,
            Err(_) => {
                skipped_files += 1;
                continue;
            }
        };
        let canonical_s = plain_path(&canonical);
        if !within(&canonical_s, &root_s) {
            skipped_files += 1;
            continue;
        }
        let meta = match fs::metadata(&canonical) {
            Ok(m) => m,
            Err(_) => {
                skipped_files += 1;
                continue;
            }
        };
        if !meta.is_file() || meta.len() > MAX_GREP_FILE_BYTES {
            skipped_files += 1;
            continue;
        }
        let file = match fs::File::open(&canonical) {
            Ok(f) => f,
            Err(_) => {
                skipped_files += 1;
                continue;
            }
        };
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let sniff_ok = match reader.fill_buf() {
            Ok(available) => {
                let sniff_len = available.len().min(GREP_SNIFF_BYTES);
                let sniff = &available[..sniff_len];
                !sniff.contains(&0) && utf8_sniff_ok(sniff)
            }
            Err(_) => false,
        };
        if !sniff_ok {
            skipped_files += 1;
            continue;
        }
        let rel = canonical
            .strip_prefix(&root)
            .unwrap_or(&canonical)
            .to_string_lossy()
            .replace('\\', "/");
        let mut buf: Vec<u8> = Vec::new();
        let mut file_matches: Vec<Value> = Vec::new();
        let mut line_no = 1usize;
        let mut line_byte_offset = 0usize;
        let mut valid_utf8 = true;
        let mut stop_all = false;
        'file: loop {
            let (n, ended_with_newline) =
                match read_bounded_line(&mut reader, &mut buf, MAX_GREP_LINE_BYTES) {
                    Ok(value) => value,
                    Err(_) => {
                        skipped_files += 1;
                        file_matches.clear();
                        valid_utf8 = false;
                        break 'file;
                    }
                };
            if n == 0 {
                break 'file;
            }
            let chunk_str = match std::str::from_utf8(&buf) {
                Ok(text) => text,
                Err(_) => {
                    skipped_files += 1;
                    file_matches.clear();
                    valid_utf8 = false;
                    break 'file;
                }
            };
            let mut slice = chunk_str;
            if let Some(stripped) = slice.strip_suffix('\n') {
                slice = stripped;
            }
            if let Some(stripped) = slice.strip_suffix('\r') {
                slice = stripped;
            }
            if let Some(m) = re.find(slice) {
                file_matches.push(json!({
                    "path": rel.as_str(),
                    "line": line_no,
                    "column": line_byte_offset + m.start() + 1,
                    "line_text": line_excerpt(slice, 500)
                }));
                if matches.len() + file_matches.len() >= limit {
                    truncated_matches = true;
                    stop_all = true;
                    break 'file;
                }
            }
            if ended_with_newline {
                line_no += 1;
                line_byte_offset = 0;
            } else {
                line_byte_offset += n;
            }
        }
        if valid_utf8 {
            files_scanned += 1;
            matches.extend(file_matches);
        }
        if stop_all {
            break 'outer;
        }
    }
    Ok(json!({
        "ok": true,
        "pattern": pattern,
        "matches": matches,
        "match_count": matches.len(),
        "truncated": truncated_files || truncated_matches,
        "files_scanned": files_scanned,
        "skipped_files": skipped_files,
        "untrusted_content": true
    }))
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn sha256_file(path: &Path) -> Result<String, HarnessError> {
    let mut fh = fs::File::open(path).map_err(HarnessError::from)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; COPY_CHUNK];
    loop {
        let n = fh.read(&mut buf).map_err(HarnessError::from)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

pub fn now_iso() -> String {
    Local::now().to_rfc3339_opts(SecondsFormat::Secs, false)
}

pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), HarnessError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(HarnessError::from)?;
    }
    let text = serde_json::to_string_pretty(value).map_err(HarnessError::from)? + "\n";
    let tmp = path.with_file_name(format!(
        "{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("out")
    ));
    {
        let mut fh = fs::File::create(&tmp).map_err(HarnessError::from)?;
        fh.write_all(text.as_bytes()).map_err(HarnessError::from)?;
        fh.flush().map_err(HarnessError::from)?;
    }
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp, path).map_err(HarnessError::from)?;
    Ok(())
}

fn walk_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>, limit: usize) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    entries.sort();
    for p in entries {
        if out.len() >= limit {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_files(root, &p, out, limit);
        } else if meta.is_file() {
            out.push(p);
        }
    }
}

pub fn list_artifacts(ws_root: &Path) -> Result<ArtifactListing, HarnessError> {
    let root = fs::canonicalize(ws_root).map_err(HarnessError::from)?;
    let mut files = Vec::new();
    for sub in ["artifacts", "reports"] {
        let dir = root.join(sub);
        if dir.is_dir() {
            walk_files(&root, &dir, &mut files, MAX_ARTIFACT_ENTRIES + 1);
        }
    }
    let mut truncated = false;
    if files.len() > MAX_ARTIFACT_ENTRIES {
        files.truncate(MAX_ARTIFACT_ENTRIES);
        truncated = true;
    }
    let mut entries = Vec::with_capacity(files.len());
    for p in files {
        let rel = p
            .strip_prefix(&root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        let sha = sha256_file(&p).unwrap_or_default();
        entries.push(ArtifactEntry {
            path: rel,
            size,
            sha256_12: sha.chars().take(12).collect(),
        });
    }
    Ok(ArtifactListing { entries, truncated })
}

pub fn read_artifact(
    ws_root: &Path,
    rel_path: &str,
    mode: &str,
    offset: u64,
    limit: usize,
) -> Result<serde_json::Value, HarnessError> {
    let path = ensure_under(ws_root, rel_path)?;
    if !path.is_file() {
        return Err(HarnessError::new("artifact.missing", format!("not a file: {}", rel_path)));
    }
    let data = fs::read(&path).map_err(HarnessError::from)?;
    let total = data.len() as u64;
    let cap = limit.min(MAX_READ_LIMIT);
    let start = offset.min(total) as usize;
    let end = (start.saturating_add(cap)).min(data.len());
    let slice = &data[start..end];
    let content = match mode {
        "hex" => hex::encode(slice),
        _ => String::from_utf8_lossy(slice).to_string(),
    };
    let truncated = end < data.len();
    Ok(serde_json::json!({
        "ok": true,
        "path": rel_path,
        "mode": if mode == "hex" { "hex" } else { "text" },
        "offset": offset,
        "length": slice.len(),
        "total_bytes": total,
        "truncated": truncated,
        "content": content,
        "untrusted_content": true
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_ws(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xa_harness_sandbox_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("artifacts")).unwrap();
        fs::create_dir_all(dir.join("reports")).unwrap();
        dir
    }

    #[test]
    fn rejects_escape_paths() {
        let ws = temp_ws("escape");
        for bad in ["../x", "a/../../x", "/etc/passwd", "C:\\Windows\\x", "foo.txt:stream", ""] {
            let err = ensure_under(&ws, bad).unwrap_err();
            assert_eq!(err.code, "path.escape", "bad path: {}", bad);
        }
        let ok = ensure_under(&ws, "artifacts/new/deep/file.json").unwrap();
        let root = PathBuf::from(plain_path(&fs::canonicalize(&ws).unwrap()));
        assert!(ok.starts_with(root));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn read_artifact_text_hex_and_cap() {
        let ws = temp_ws("read");
        let p = ws.join("artifacts/sample.bin");
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&p, &data).unwrap();
        let hex_out = read_artifact(&ws, "artifacts/sample.bin", "hex", 0, 1_000_000).unwrap();
        assert_eq!(hex_out["content"].as_str().unwrap().len(), MAX_READ_LIMIT * 2);
        assert_eq!(hex_out["truncated"], true);
        let txt = read_artifact(&ws, "artifacts/sample.bin", "text", 0, 10).unwrap();
        assert_eq!(txt["length"], 10);
        let list = list_artifacts(&ws).unwrap();
        assert_eq!(list.entries.len(), 1);
        assert_eq!(list.entries[0].path, "artifacts/sample.bin");
        assert_eq!(safe_name("a b/c"), "a_b_c");
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn write_append_edit_artifacts_with_sandbox() {
        let ws = temp_ws("write");
        let written = write_artifact(&ws, "artifacts/reimpl/foo.c", "int add(int a, int b) {\n", false)
            .unwrap();
        assert_eq!(written["created"], true);
        assert_eq!(written["path"], "artifacts/reimpl/foo.c");
        let appended = write_artifact(&ws, "artifacts/reimpl/foo.c", "    return a + b;\n}\n", true)
            .unwrap();
        assert_eq!(appended["created"], false);
        assert_eq!(
            fs::read_to_string(ws.join("artifacts/reimpl/foo.c")).unwrap(),
            "int add(int a, int b) {\n    return a + b;\n}\n"
        );

        let edited = edit_artifact(&ws, "artifacts/reimpl/foo.c", "a + b", "b + a", false).unwrap();
        assert_eq!(edited["replacements"], 1);
        assert!(fs::read_to_string(ws.join("artifacts/reimpl/foo.c"))
            .unwrap()
            .contains("b + a"));

        write_artifact(&ws, "artifacts/reimpl/dup.txt", "x x", false).unwrap();
        let ambiguous = edit_artifact(&ws, "artifacts/reimpl/dup.txt", "x", "y", false).unwrap_err();
        assert_eq!(ambiguous.code, "artifact.ambiguous");
        let all = edit_artifact(&ws, "artifacts/reimpl/dup.txt", "x", "y", true).unwrap();
        assert_eq!(all["replacements"], 2);
        assert_eq!(
            fs::read_to_string(ws.join("artifacts/reimpl/dup.txt")).unwrap(),
            "y y"
        );
        let missing = edit_artifact(&ws, "artifacts/reimpl/nope.txt", "x", "y", false).unwrap_err();
        assert_eq!(missing.code, "artifact.missing");
        let not_found = edit_artifact(&ws, "artifacts/reimpl/dup.txt", "z", "y", false).unwrap_err();
        assert_eq!(not_found.code, "artifact.not_found");

        let report_written = write_artifact(&ws, "reports/notes.md", "initial\n", false).unwrap();
        assert_eq!(report_written["created"], true);
        let report_edited =
            edit_artifact(&ws, "reports/notes.md", "initial", "updated", false).unwrap();
        assert_eq!(report_edited["replacements"], 1);
        assert_eq!(fs::read_to_string(ws.join("reports/notes.md")).unwrap(), "updated\n");

        for bad in ["sample/x.bin", "../x", "artifacts/../sample/x"] {
            let err = write_artifact(&ws, bad, "x", false).unwrap_err();
            assert_eq!(err.code, "path.escape", "bad write path: {}", bad);
        }
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn grep_artifacts_searches_text_and_is_bounded() {
        let ws = temp_ws("grep");
        write_artifact(&ws, "artifacts/a.txt", "Alpha\nbeta alpha\n", false).unwrap();
        fs::write(ws.join("reports/b.md"), "alpha report\n").unwrap();
        write_artifact(&ws, "artifacts/reimpl/code.c", "int x = 1;\nreturn x;\n", false).unwrap();
        fs::write(ws.join("artifacts/bin.dat"), [0xff, 0xfe, 0x00, 0x01]).unwrap();

        let found = grep_artifacts(&ws, "alpha", None, false, 100).unwrap();
        assert_eq!(found["match_count"], 3);
        assert_eq!(found["skipped_files"], 1);
        let paths: Vec<&str> = found["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["path"].as_str().unwrap())
            .collect();
        assert!(paths.contains(&"artifacts/a.txt"));
        assert!(paths.contains(&"reports/b.md"));
        assert_eq!(found["matches"][0]["line"], 1);

        let bounded = grep_artifacts(&ws, "alpha", None, false, 1).unwrap();
        assert_eq!(bounded["match_count"], 1);
        assert_eq!(bounded["truncated"], true);

        let one_file = grep_artifacts(&ws, "return", Some("artifacts/reimpl/code.c"), true, 10)
            .unwrap();
        assert_eq!(one_file["match_count"], 1);
        assert_eq!(one_file["matches"][0]["line"], 2);

        let big = format!("{}\nneedle\n", "x".repeat(3 * 1024 * 1024));
        fs::write(ws.join("artifacts/big.txt"), big).unwrap();
        let big_found =
            grep_artifacts(&ws, "needle", Some("artifacts/big.txt"), true, 10).unwrap();
        assert_eq!(big_found["match_count"], 1);
        assert_eq!(big_found["matches"][0]["line"], 2);

        let bad = grep_artifacts(&ws, "[", None, true, 10).unwrap_err();
        assert_eq!(bad.code, "tool.bad_args");
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn grep_artifacts_streams_large_files_and_skips_invalid() {
        let ws = temp_ws("grep_stream");
        let filler = "x".repeat(60);
        let mut big = String::new();
        for i in 0..32_000 {
            big.push_str(&format!("l{:06} {}\n", i, filler));
        }
        big.push_str("needle end\n");
        assert!(big.len() > 2 * 1024 * 1024);
        fs::write(ws.join("artifacts/big.txt"), big).unwrap();
        let found = grep_artifacts(&ws, "needle", Some("artifacts/big.txt"), true, 10).unwrap();
        assert_eq!(found["match_count"], 1);
        assert_eq!(found["matches"][0]["line"], 32_001);
        assert_eq!(found["matches"][0]["line_text"], "needle end");

        let mut single = "a".repeat(1_500_000);
        single.push_str("needle\n");
        fs::write(ws.join("artifacts/single.txt"), single).unwrap();
        let inline =
            grep_artifacts(&ws, "needle", Some("artifacts/single.txt"), true, 10).unwrap();
        assert_eq!(inline["match_count"], 1);
        assert_eq!(inline["matches"][0]["line"], 1);
        assert_eq!(inline["matches"][0]["column"], 1_500_001);

        fs::write(ws.join("artifacts/nul.dat"), b"needle\x00more\n").unwrap();
        let nul = grep_artifacts(&ws, "needle", Some("artifacts/nul.dat"), true, 10).unwrap();
        assert_eq!(nul["match_count"], 0);
        assert_eq!(nul["skipped_files"], 1);
        assert_eq!(nul["files_scanned"], 0);

        let mut invalid = Vec::new();
        invalid.extend_from_slice(b"needle first\n");
        invalid.extend(std::iter::repeat(b'a').take(9000));
        invalid.extend_from_slice(b"\xff\n");
        fs::write(ws.join("artifacts/invalid.txt"), invalid).unwrap();
        let rolled = grep_artifacts(
            &ws,
            "needle",
            Some("artifacts/invalid.txt"),
            true,
            10,
        )
        .unwrap();
        assert_eq!(rolled["match_count"], 0);
        assert_eq!(rolled["skipped_files"], 1);
        assert_eq!(rolled["files_scanned"], 0);

        let mut many = String::new();
        for i in 0..1000 {
            many.push_str(&format!("needle {}\n", i));
        }
        fs::write(ws.join("artifacts/many.txt"), many).unwrap();
        let early =
            grep_artifacts(&ws, "needle", Some("artifacts/many.txt"), true, 2).unwrap();
        assert_eq!(early["match_count"], 2);
        assert_eq!(early["truncated"], true);
        assert_eq!(early["matches"][0]["line"], 1);
        assert_eq!(early["matches"][1]["line"], 2);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn delete_move_binary_and_harness_protection() {
        use base64::Engine as _;
        let ws = temp_ws("fileops");
        write_artifact(&ws, "artifacts/a.txt", "hello", false).unwrap();
        let moved =
            move_artifact(&ws, "artifacts/a.txt", "artifacts/sub/b.txt", false).unwrap();
        assert_eq!(moved["bytes"], 5);
        assert_eq!(moved["from"], "artifacts/a.txt");
        assert_eq!(moved["to"], "artifacts/sub/b.txt");
        assert!(!ws.join("artifacts/a.txt").exists());
        assert_eq!(
            fs::read_to_string(ws.join("artifacts/sub/b.txt")).unwrap(),
            "hello"
        );

        write_artifact(&ws, "artifacts/c.txt", "c", false).unwrap();
        let conflict =
            move_artifact(&ws, "artifacts/sub/b.txt", "artifacts/c.txt", false).unwrap_err();
        assert_eq!(conflict.code, "artifact.exists");
        let overwritten =
            move_artifact(&ws, "artifacts/sub/b.txt", "artifacts/c.txt", true).unwrap();
        assert_eq!(overwritten["bytes"], 5);
        assert_eq!(
            fs::read_to_string(ws.join("artifacts/c.txt")).unwrap(),
            "hello"
        );
        let missing =
            move_artifact(&ws, "artifacts/nope.txt", "artifacts/d.txt", false).unwrap_err();
        assert_eq!(missing.code, "artifact.missing");

        fs::create_dir_all(ws.join("artifacts/dir")).unwrap();
        let dir_err = delete_artifact(&ws, "artifacts/dir").unwrap_err();
        assert_eq!(dir_err.code, "artifact.is_dir");
        let deleted = delete_artifact(&ws, "artifacts/c.txt").unwrap();
        assert_eq!(deleted["deleted"], true);
        assert!(!ws.join("artifacts/c.txt").exists());
        let del_missing = delete_artifact(&ws, "artifacts/c.txt").unwrap_err();
        assert_eq!(del_missing.code, "artifact.missing");

        let raw = b"\x00\x01\x02binary\xff";
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
        let written = write_binary_artifact(&ws, "artifacts/blob.bin", &encoded).unwrap();
        assert_eq!(written["bytes"], raw.len());
        assert_eq!(written["created"], true);
        assert_eq!(written["sha256"], sha256_bytes(raw));
        assert_eq!(fs::read(ws.join("artifacts/blob.bin")).unwrap(), raw);
        let again = write_binary_artifact(&ws, "artifacts/blob.bin", &encoded).unwrap();
        assert_eq!(again["created"], false);
        let bad = write_binary_artifact(&ws, "artifacts/bad.bin", "!!!not base64!!!")
            .unwrap_err();
        assert_eq!(bad.code, "tool.bad_args");
        let huge = vec![0u8; MAX_WRITE_LIMIT + 1];
        let huge_b64 = base64::engine::general_purpose::STANDARD.encode(&huge);
        let too_large = write_binary_artifact(&ws, "artifacts/huge.bin", &huge_b64)
            .unwrap_err();
        assert_eq!(too_large.code, "artifact.too_large");

        fs::create_dir_all(ws.join("artifacts/harness/sess")).unwrap();
        fs::write(ws.join("artifacts/harness/sess/transcript.jsonl"), "{}").unwrap();
        let protected = [
            (
                "delete",
                delete_artifact(&ws, "artifacts/harness/sess/transcript.jsonl").unwrap_err(),
            ),
            (
                "move",
                move_artifact(
                    &ws,
                    "artifacts/harness/sess/transcript.jsonl",
                    "artifacts/out.jsonl",
                    false,
                )
                .unwrap_err(),
            ),
            (
                "binary",
                write_binary_artifact(&ws, "artifacts/harness/sess/new.bin", "AA==")
                    .unwrap_err(),
            ),
        ];
        for (label, err) in protected {
            assert_eq!(err.code, "path.protected", "{}", label);
        }
        assert!(ws.join("artifacts/harness/sess/transcript.jsonl").is_file());
        let escape = write_binary_artifact(&ws, "sample/x.bin", "AA==").unwrap_err();
        assert_eq!(escape.code, "path.escape");
        let _ = fs::remove_dir_all(&ws);
    }
}
