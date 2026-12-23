use crate::error::HarnessError;
use crate::ledger::SessionNotebook;
use crate::sandbox::{ensure_under, now_iso};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;

pub const ANALYSIS_REPORT_REL: &str = "reports/analysis.md";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RoleStat {
    pub role: String,
    pub model: String,
    pub steps: usize,
    pub tool_calls: usize,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub max_steps: usize,
    pub max_tool_calls: usize,
    pub stop_reason: String,
    #[serde(default)]
    pub budget_mode: String,
    #[serde(default)]
    pub soft_notices: usize,
}

fn limit_cell(limit: usize) -> String {
    if limit == 0 {
        "∞".to_string()
    } else {
        limit.to_string()
    }
}

fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\r', "").replace('\n', "<br>")
}

fn latest_stages(manifest: &Value) -> Vec<Value> {
    let mut map: Vec<(String, Value)> = Vec::new();
    if let Some(stages) = manifest.get("stages").and_then(|s| s.as_array()) {
        for rec in stages {
            let id = rec.get("id").and_then(|s| s.as_str()).unwrap_or("").to_string();
            if id.is_empty() {
                continue;
            }
            if let Some(entry) = map.iter_mut().find(|(k, _)| *k == id) {
                entry.1 = rec.clone();
            } else {
                map.push((id, rec.clone()));
            }
        }
    }
    map.into_iter().map(|(_, v)| v).collect()
}

fn evidence_text(evidence: &[crate::ledger::EvidenceRef]) -> String {
    if evidence.is_empty() {
        return "none".into();
    }
    evidence
        .iter()
        .map(|e| {
            let note = e
                .note
                .as_deref()
                .filter(|n| !n.is_empty())
                .map(|n| format!(" ({})", n))
                .unwrap_or_default();
            format!("{}:{}{}", e.kind, e.reference, note)
        })
        .collect::<Vec<_>>()
        .join("; ")
}

pub fn render_analysis_report(
    notebook: &SessionNotebook,
    manifest: &Value,
    stats: &[RoleStat],
    stages_run: &[String],
    note: Option<&str>,
    primary_summary: Option<&str>,
    reimpl_checks: &[crate::reimpl::ReimplCheckResult],
) -> String {
    let sample = manifest.get("sample").cloned().unwrap_or_else(|| serde_json::json!({}));
    let sample_name = sample
        .get("original_name")
        .or_else(|| sample.get("workspace_path"))
        .and_then(|v| v.as_str())
        .unwrap_or("sample");
    let sample_sha = sample
        .get("sha256")
        .and_then(|v| v.as_str())
        .unwrap_or(&notebook.sample_sha256);
    let format = sample.get("format").and_then(|v| v.as_str()).unwrap_or("unknown");
    let arch = sample.get("arch").and_then(|v| v.as_str()).unwrap_or("unknown");
    let size = sample.get("size").map(|v| v.to_string()).unwrap_or_else(|| "unknown".into());

    let mut lines: Vec<String> = Vec::new();
    let mut add = |s: String| lines.push(s);

    add(format!("# 分析报告: {}", sample_name));
    add(String::new());
    add("中文叙述 + 英文标识符；顺序遵循 机制 → 证据 → 局限。".into());
    add(String::new());
    add("| 字段 | 值 |".into());
    add("| --- | --- |".into());
    add(format!("| session_id | `{}` |", cell(&notebook.session_id)));
    add(format!("| sample_sha256 | `{}` |", cell(sample_sha)));
    add(format!("| format / arch / size | {} / {} / {} bytes |", format, arch, size));
    add(format!("| goal | {} |", cell(&notebook.goal)));
    add(format!(
        "| route | {} |",
        cell(notebook.route.as_deref().unwrap_or("unknown"))
    ));
    add(format!(
        "| playbook | {} |",
        cell(notebook.playbook.as_deref().unwrap_or("unknown"))
    ));
    add(format!("| generated | {} |", now_iso()));
    if let Some(n) = note {
        if !n.is_empty() {
            add(format!("| note | {} |", cell(n)));
        }
    }
    add(String::new());

    // §0 primary model analysis summary
    add("## 0. 主模型分析总结".into());
    add(String::new());
    match primary_summary.map(str::trim).filter(|s| !s.is_empty()) {
        Some(summary) => add(summary.to_string()),
        None => add("- 主模型未输出最终总结文本（详见下方结构化证据附录）。".into()),
    }
    add(String::new());

    // §1 questions and mechanism summary
    add("## 1. 问题与机制摘要".into());
    add(String::new());
    add("### 问题".into());
    add(String::new());
    if notebook.questions.is_empty() {
        add("- 未记录结构化问题。".into());
    } else {
        add("| # | 问题 | 范围 | 成功判据 | 停止条件 | 状态 | 回答 |".into());
        add("| --- | --- | --- | --- | --- | --- | --- |".into());
        for q in &notebook.questions {
            add(format!(
                "| {} | {} | {} | {} | {} | {} | {} |",
                cell(&q.id),
                cell(&q.question),
                cell(&q.scope),
                cell(&q.success_criteria),
                cell(&q.stop_condition),
                cell(&q.status),
                cell(q.answer.as_deref().unwrap_or(""))
            ));
        }
    }
    add(String::new());
    add("### 机制摘要".into());
    add(String::new());
    if notebook.findings.is_empty() {
        add("- 未记录 finding。".into());
    } else {
        for f in &notebook.findings {
            add(format!(
                "- {} [{} / {} / {}]: {}",
                f.id,
                f.category,
                f.confidence,
                f.verification.status,
                cell(&f.summary)
            ));
        }
    }
    add(String::new());

    // §2 verified findings table
    add("## 2. 经核验 Findings".into());
    add(String::new());
    if notebook.findings.is_empty() {
        add("- 无 finding。".into());
    } else {
        add("| ID | 结论 | 分类 | 置信度 | 盲审状态 | 地址 | 证据 |".into());
        add("| --- | --- | --- | --- | --- | --- | --- |".into());
        for f in &notebook.findings {
            let mut verification = f.verification.status.clone();
            if let Some(note) = f.verification.note.as_deref().filter(|n| !n.is_empty()) {
                verification.push_str(&format!(" ({})", note));
            }
            let mut evidence = evidence_text(&f.evidence);
            if !f.verification.checked_evidence.is_empty() {
                evidence.push_str(" | blind-check: ");
                evidence.push_str(&evidence_text(&f.verification.checked_evidence));
            }
            add(format!(
                "| {} | {} | {} | {} | {} | {} | {} |",
                cell(&f.id),
                cell(&f.summary),
                cell(&f.category),
                cell(&f.confidence),
                cell(&verification),
                cell(&f.addresses.join(", ")),
                cell(&evidence)
            ));
        }
    }
    add(String::new());

    // §3 hypotheses and bounded negatives
    add("## 3. 假设与否定边界".into());
    add(String::new());
    add("### 假设".into());
    add(String::new());
    if notebook.hypotheses.is_empty() {
        add("- 无假设记录。".into());
    } else {
        add("| ID | 假设 | 状态 | 备注 |".into());
        add("| --- | --- | --- | --- |".into());
        for h in &notebook.hypotheses {
            add(format!(
                "| {} | {} | {} | {} |",
                cell(&h.id),
                cell(&h.statement),
                cell(&h.status),
                cell(h.note.as_deref().unwrap_or(""))
            ));
        }
    }
    add(String::new());
    add("### 否定结果（带边界）".into());
    add(String::new());
    if notebook.negative_results.is_empty() {
        add("- 无否定结果记录。".into());
    } else {
        add("| 范围 | 查询 | 结果 | 作者 |".into());
        add("| --- | --- | --- | --- |".into());
        for n in &notebook.negative_results {
            add(format!(
                "| {} | {} | {} | {} |",
                cell(&n.scope),
                cell(&n.query),
                cell(&n.result),
                cell(&n.author)
            ));
        }
    }
    add(String::new());
    add("### 开放线索（非证据）".into());
    add(String::new());
    if notebook.leads.is_empty() {
        add("- 无线索记录。".into());
    } else {
        for l in &notebook.leads {
            add(format!(
                "- {} (non_evidence=true): {}{}",
                l.id,
                cell(&l.lead),
                l.next_step
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(|s| format!(" [next: {}]", cell(s)))
                    .unwrap_or_default()
            ));
        }
    }
    add(String::new());

    // §4 stages and NOT_RUN/limitations
    add("## 4. 阶段与 NOT_RUN / 局限".into());
    add(String::new());
    let stages = latest_stages(manifest);
    if stages.is_empty() {
        add("- manifest 中没有阶段记录。".into());
    } else {
        add("| Stage | Status | Gate | Verification | Summary |".into());
        add("| --- | --- | --- | --- | --- |".into());
        for rec in &stages {
            let id = rec.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let status = rec.get("status").and_then(|v| v.as_str()).unwrap_or("");
            let verification = rec.get("verification").cloned().unwrap_or_else(|| serde_json::json!({}));
            let gate = verification.get("gate").and_then(|v| v.as_str()).unwrap_or("");
            let result = verification.get("result").and_then(|v| v.as_str()).unwrap_or("not_run");
            let summary = rec.get("summary").and_then(|v| v.as_str()).unwrap_or("");
            add(format!(
                "| {} | {} | {} | {} | {} |",
                cell(id),
                cell(status),
                cell(gate),
                cell(result),
                cell(summary)
            ));
        }
    }
    add(String::new());
    if !stages_run.is_empty() {
        add(format!("本次会话执行阶段: {}", stages_run.join(" -> ")));
        add(String::new());
    }
    if !reimpl_checks.is_empty() {
        add("### 重实现产物校验 (reimpl)".into());
        add(String::new());
        add("| Path | Target | Language | Completeness | Metadata | Syntax Check | Detail |".into());
        add("| --- | --- | --- | --- | --- | --- | --- |".into());
        for chk in reimpl_checks {
            let metadata = if chk.metadata_ok {
                "ok".to_string()
            } else if chk.missing_fields.is_empty() {
                "invalid".to_string()
            } else {
                format!("missing: {}", chk.missing_fields.join(", "))
            };
            let syntax = match chk.syntax_check.compiler.as_deref() {
                Some(compiler) => format!("{} ({})", chk.syntax_check.status, compiler),
                None => chk.syntax_check.status.clone(),
            };
            add(format!(
                "| {} | {} | {} | {} | {} | {} | {} |",
                cell(&chk.path),
                cell(chk.target.as_deref().unwrap_or("")),
                cell(&chk.language),
                cell(&chk.completeness),
                cell(&metadata),
                cell(&syntax),
                cell(&chk.syntax_check.detail)
            ));
        }
        add(String::new());
    }
    let limitations: Vec<String> = stages
        .iter()
        .filter(|rec| {
            let status = rec.get("status").and_then(|v| v.as_str()).unwrap_or("");
            let result = rec
                .get("verification")
                .and_then(|v| v.get("result"))
                .and_then(|v| v.as_str())
                .unwrap_or("not_run");
            status != "ok" || result != "pass"
        })
        .map(|rec| {
            let id = rec.get("id").and_then(|v| v.as_str()).unwrap_or("?");
            let status = rec.get("status").and_then(|v| v.as_str()).unwrap_or("?");
            let verification = rec.get("verification").cloned().unwrap_or_else(|| serde_json::json!({}));
            let gate = verification.get("gate").and_then(|v| v.as_str()).unwrap_or("");
            let result = verification.get("result").and_then(|v| v.as_str()).unwrap_or("not_run");
            let detail = verification.get("detail").and_then(|v| v.as_str()).unwrap_or("");
            format!(
                "- {}: status={} verification={} gate={}{}",
                id,
                status,
                result,
                gate,
                if detail.is_empty() { String::new() } else { format!(" ({})", detail) }
            )
        })
        .collect();
    if limitations.is_empty() {
        add("- 当前记录中没有 NOT_RUN / failed 阶段；结论仍受工具覆盖范围与样本版本限制。".into());
    } else {
        add("NOT_RUN / 局限清单:".into());
        for l in limitations {
            add(l);
        }
    }
    add(String::new());

    // §5 role budget and tool stats
    add("## 5. 角色预算与工具使用统计".into());
    add(String::new());
    if stats.is_empty() {
        add("- 无角色执行记录（可能在引导阶段停止）。".into());
    } else {
        add("| Role | Model | Steps | Tool calls | Input tokens | Output tokens | Stop reason | Budget mode | Soft notices |".into());
        add("| --- | --- | --- | --- | --- | --- | --- | --- | --- |".into());
        for s in stats {
            add(format!(
                "| {} | {} | {}/{} | {}/{} | {} | {} | {} | {} | {} |",
                cell(&s.role),
                cell(&s.model),
                s.steps,
                limit_cell(s.max_steps),
                s.tool_calls,
                limit_cell(s.max_tool_calls),
                s.input_tokens,
                s.output_tokens,
                cell(&s.stop_reason),
                cell(&s.budget_mode),
                s.soft_notices
            ));
        }
    }
    add(String::new());
    lines.join("\n")
}

pub fn write_analysis_report(
    ws_root: &Path,
    notebook: &SessionNotebook,
    manifest: &Value,
    stats: &[RoleStat],
    stages_run: &[String],
    note: Option<&str>,
    primary_summary: Option<&str>,
) -> Result<String, HarnessError> {
    let path = ensure_under(ws_root, ANALYSIS_REPORT_REL)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(HarnessError::from)?;
    }
    let reimpl_checks = crate::reimpl::load_workspace_checks(ws_root);
    let text = render_analysis_report(
        notebook,
        manifest,
        stats,
        stages_run,
        note,
        primary_summary,
        &reimpl_checks,
    );
    fs::write(&path, text).map_err(HarnessError::from)?;
    Ok(ANALYSIS_REPORT_REL.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{EvidenceRef, FindingInput, SessionNotebook};
    use serde_json::json;
    use std::path::PathBuf;

    #[test]
    fn renders_sections_and_facts() {
        let ws: PathBuf = std::env::temp_dir().join(format!("xa_harness_report_{}", std::process::id()));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("artifacts")).unwrap();
        fs::write(ws.join("artifacts/proof.json"), "{}").unwrap();
        let manifest = json!({
            "sample": {
                "original_name": "demo.exe",
                "sha256": "abc123",
                "format": "PE",
                "arch": "x64",
                "size": 1024
            },
            "stages": [
                {"id": "triage", "status": "ok", "summary": "parsed", "verification": {"gate": "x", "result": "pass"}},
                {"id": "decompile:open", "status": "not_run", "summary": "not run: missing tool", "verification": {"gate": "feature.native_decompile", "result": "not_run", "detail": "mashbox missing"}}
            ]
        });
        let mut nb = SessionNotebook::new("sess-1", "abc123", "find the check", Some("native-x64".into()), Some("native".into()));
        nb.add_question("Where is the check?", "0x401000-0x401100", "call site found", "stop after xref");
        nb.add_hypothesis("config decoded by xor");
        nb.add_negative_result("module 0x400000-0x408000", "xrefs address=0x401000", "no direct refs", "static");
        nb.add_lead("maybe imports RPM", Some("check xrefs".into()));
        nb.add_finding(
            &ws,
            &manifest,
            FindingInput {
                summary: "check at 0x401010 compares magic".into(),
                category: "OBSERVED".into(),
                confidence: "high".into(),
                addresses: vec!["0x401010".into()],
                evidence: vec![EvidenceRef { kind: "artifact".into(), reference: "artifacts/proof.json".into(), note: None }],
                created_by: "static".into(),
            },
        )
        .unwrap();
        nb.verify_finding(
            &ws,
            &manifest,
            "F-1",
            "confirmed",
            "verifier",
            "checked artifact",
            &[EvidenceRef { kind: "artifact".into(), reference: "artifacts/proof.json".into(), note: None }],
        )
        .unwrap();
        let stats = vec![RoleStat {
            role: "orchestrator".into(),
            model: "mock".into(),
            steps: 2,
            tool_calls: 1,
            input_tokens: 10,
            output_tokens: 5,
            max_steps: 20,
            max_tool_calls: 36,
            stop_reason: "completed".into(),
            budget_mode: "soft_only".into(),
            soft_notices: 1,
        }];
        let rel = write_analysis_report(
            &ws,
            &nb,
            &manifest,
            &stats,
            &["triage".to_string()],
            Some("note"),
            Some("主模型结论：入口校验位于 0x401010。"),
        )
        .unwrap();
        assert_eq!(rel, "reports/analysis.md");
        let text = fs::read_to_string(ws.join(rel)).unwrap();
        for needle in [
            "## 0. 主模型分析总结",
            "主模型结论：入口校验位于 0x401010。",
            "## 1. 问题与机制摘要",
            "Where is the check?",
            "## 2. 经核验 Findings",
            "OBSERVED",
            "high",
            "confirmed",
            "0x401010",
            "artifacts/proof.json",
            "## 3. 假设与否定边界",
            "xrefs address=0x401000",
            "no direct refs",
            "non_evidence=true",
            "## 4. 阶段与 NOT_RUN / 局限",
            "NOT_RUN",
            "decompile:open",
            "mashbox missing",
            "## 5. 角色预算与工具使用统计",
            "orchestrator",
            "2/20",
            "1/36",
            "soft_only",
            "| 1 |",
        ] {
            assert!(text.contains(needle), "missing {} in:\n{}", needle, text);
        }
        let _ = fs::remove_dir_all(&ws);
    }
}
