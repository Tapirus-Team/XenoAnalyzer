use crate::error::HarnessError;
use crate::sandbox::{ensure_under, now_iso, safe_name, write_json_atomic};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

pub const CATEGORIES: [&str; 4] = ["OBSERVED", "DERIVED", "INFERRED", "UNKNOWN"];
pub const CONFIDENCES: [&str; 3] = ["high", "medium", "low"];
pub const HYPOTHESIS_STATUSES: [&str; 4] = ["proposed", "testing", "confirmed", "rejected"];
pub const VERIFY_STATUSES: [&str; 3] = ["confirmed", "downgraded", "rejected"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceRef {
    pub kind: String,
    #[serde(rename = "ref")]
    pub reference: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verification {
    pub status: String,
    #[serde(default)]
    pub checked_by: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub checked_evidence: Vec<EvidenceRef>,
}

impl Default for Verification {
    fn default() -> Self {
        Self {
            status: "unverified".into(),
            checked_by: None,
            note: None,
            checked_evidence: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub summary: String,
    pub category: String,
    pub confidence: String,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
    #[serde(default)]
    pub verification: Verification,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Question {
    pub id: String,
    pub question: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub success_criteria: String,
    #[serde(default)]
    pub stop_condition: String,
    #[serde(default = "default_open")]
    pub status: String,
    #[serde(default)]
    pub answer: Option<String>,
}

fn default_open() -> String {
    "open".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hypothesis {
    pub id: String,
    pub statement: String,
    #[serde(default = "default_proposed")]
    pub status: String,
    #[serde(default)]
    pub note: Option<String>,
}

fn default_proposed() -> String {
    "proposed".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lead {
    pub id: String,
    pub lead: String,
    #[serde(default = "default_true")]
    pub non_evidence: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NegativeResult {
    pub scope: String,
    pub query: String,
    pub result: String,
    #[serde(default)]
    pub author: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingInput {
    pub summary: String,
    pub category: String,
    pub confidence: String,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
    #[serde(default)]
    pub created_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionNotebook {
    pub schema: u32,
    pub session_id: String,
    pub sample_sha256: String,
    pub goal: String,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub playbook: Option<String>,
    #[serde(default)]
    pub questions: Vec<Question>,
    #[serde(default)]
    pub hypotheses: Vec<Hypothesis>,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub leads: Vec<Lead>,
    #[serde(default)]
    pub negative_results: Vec<NegativeResult>,
    #[serde(default)]
    pub recorded_tool_calls: HashSet<String>,
}

pub fn session_dir_rel(session_id: &str) -> String {
    format!("artifacts/harness/{}", safe_name(session_id))
}

pub fn notebook_rel_path(session_id: &str) -> String {
    format!("{}/notebook.json", session_dir_rel(session_id))
}

pub fn context_rel_path(session_id: &str) -> String {
    format!("{}/context.json", session_dir_rel(session_id))
}

pub fn conversation_rel_path(session_id: &str) -> String {
    format!("{}/conversation.json", session_dir_rel(session_id))
}

pub fn conversation_archive_rel_path(session_id: &str) -> String {
    format!("{}/conversation.full.jsonl", session_dir_rel(session_id))
}

pub fn legacy_conversation_archive_rel_path(session_id: &str) -> String {
    format!("{}/conversation.full.json", session_dir_rel(session_id))
}

pub fn spills_dir_rel(session_id: &str) -> String {
    format!("{}/spills", session_dir_rel(session_id))
}

pub fn decoded_dir_rel(session_id: &str) -> String {
    format!("{}/decoded", session_dir_rel(session_id))
}

fn bad_evidence(msg: impl Into<String>) -> HarnessError {
    HarnessError::new("evidence.required", msg)
}

fn manifest_has_stage(manifest: &Value, stage_id: &str) -> bool {
    manifest
        .get("stages")
        .and_then(|s| s.as_array())
        .map(|stages| {
            stages
                .iter()
                .any(|s| s.get("id").and_then(|id| id.as_str()) == Some(stage_id))
        })
        .unwrap_or(false)
}

fn validate_evidence_ref(
    ws_root: &Path,
    session_id: &str,
    manifest: &Value,
    recorded_calls: &HashSet<String>,
    eref: &EvidenceRef,
) -> Result<(), String> {
    let reference = eref.reference.trim();
    if reference.is_empty() {
        return Err("evidence ref is empty".into());
    }
    match eref.kind.as_str() {
        "artifact" => {
            let path = ensure_under(ws_root, reference).map_err(|e| e.message)?;
            if !path.is_file() {
                return Err(format!("artifact does not exist: {}", reference));
            }
            Ok(())
        }
        "stage" => {
            if manifest_has_stage(manifest, reference) {
                Ok(())
            } else {
                Err(format!("stage not present in manifest: {}", reference))
            }
        }
        "spill" => {
            let path = ensure_under(ws_root, reference).map_err(|e| e.message)?;
            if !path.is_file() {
                return Err(format!("spill does not exist: {}", reference));
            }
            let prefix = format!("{}/", spills_dir_rel(session_id));
            let normalized = reference.replace('\\', "/");
            if !normalized.starts_with(&prefix) {
                return Err(format!("spill is not under session spills dir: {}", reference));
            }
            Ok(())
        }
        "query" => {
            if recorded_calls.contains(reference) {
                Ok(())
            } else {
                Err(format!("query call id not recorded in session: {}", reference))
            }
        }
        "va" => Ok(()),
        other => Err(format!("unsupported evidence kind: {}", other)),
    }
}

fn validate_evidence_list(
    ws_root: &Path,
    session_id: &str,
    manifest: &Value,
    recorded_calls: &HashSet<String>,
    evidence: &[EvidenceRef],
    require_non_empty: bool,
) -> Result<(), HarnessError> {
    if require_non_empty && evidence.is_empty() {
        return Err(bad_evidence("finding requires at least one evidence reference"));
    }
    let has_primary = evidence
        .iter()
        .any(|e| matches!(e.kind.as_str(), "artifact" | "stage" | "spill" | "query"));
    if !evidence.is_empty() && !has_primary {
        return Err(bad_evidence(
            "evidence must include at least one artifact/stage/spill/query reference; bare va is supplementary only",
        ));
    }
    for eref in evidence {
        if let Err(reason) = validate_evidence_ref(
            ws_root,
            session_id,
            manifest,
            recorded_calls,
            eref,
        ) {
            return Err(bad_evidence(reason));
        }
    }
    Ok(())
}

fn next_id(prefix: &str, existing: &[String]) -> String {
    let mut max = 0usize;
    for id in existing {
        if let Some(rest) = id.strip_prefix(prefix) {
            if let Ok(n) = rest.parse::<usize>() {
                max = max.max(n);
            }
        }
    }
    format!("{}{}", prefix, max + 1)
}

impl SessionNotebook {
    pub fn new(
        session_id: impl Into<String>,
        sample_sha256: impl Into<String>,
        goal: impl Into<String>,
        route: Option<String>,
        playbook: Option<String>,
    ) -> Self {
        Self {
            schema: 1,
            session_id: session_id.into(),
            sample_sha256: sample_sha256.into(),
            goal: goal.into(),
            route,
            playbook,
            questions: Vec::new(),
            hypotheses: Vec::new(),
            findings: Vec::new(),
            leads: Vec::new(),
            negative_results: Vec::new(),
            recorded_tool_calls: HashSet::new(),
        }
    }

    pub fn path(ws_root: &Path, session_id: &str) -> Result<PathBuf, HarnessError> {
        ensure_under(ws_root, &notebook_rel_path(session_id))
    }

    pub fn load(ws_root: &Path, session_id: &str) -> Result<Option<Self>, HarnessError> {
        let path = Self::path(ws_root, session_id)?;
        if !path.is_file() {
            return Ok(None);
        }
        let text = fs::read_to_string(&path).map_err(HarnessError::from)?;
        let nb: SessionNotebook = serde_json::from_str(&text)?;
        Ok(Some(nb))
    }

    pub fn save(&self, ws_root: &Path) -> Result<(), HarnessError> {
        let path = Self::path(ws_root, &self.session_id)?;
        write_json_atomic(&path, self)
    }

    pub fn record_tool_call(&mut self, id: &str) {
        if !id.is_empty() {
            self.recorded_tool_calls.insert(id.to_string());
        }
    }

    pub fn add_question(
        &mut self,
        question: impl Into<String>,
        scope: impl Into<String>,
        success_criteria: impl Into<String>,
        stop_condition: impl Into<String>,
    ) -> Question {
        let ids: Vec<String> = self.questions.iter().map(|q| q.id.clone()).collect();
        let q = Question {
            id: next_id("Q", &ids),
            question: question.into(),
            scope: scope.into(),
            success_criteria: success_criteria.into(),
            stop_condition: stop_condition.into(),
            status: "open".into(),
            answer: None,
        };
        self.questions.push(q.clone());
        q
    }

    pub fn update_question(
        &mut self,
        id: &str,
        status: Option<String>,
        answer: Option<String>,
    ) -> Result<Question, HarnessError> {
        let Some(q) = self.questions.iter_mut().find(|q| q.id == id) else {
            return Err(HarnessError::new("notebook.missing", format!("question not found: {}", id)));
        };
        if let Some(st) = status {
            if !matches!(st.as_str(), "open" | "supported" | "rejected" | "untested" | "unknown") {
                return Err(HarnessError::new("notebook.invalid", format!("invalid question status: {}", st)));
            }
            q.status = st;
        }
        if let Some(ans) = answer {
            q.answer = Some(ans);
        }
        Ok(q.clone())
    }

    pub fn add_hypothesis(&mut self, statement: impl Into<String>) -> Hypothesis {
        let ids: Vec<String> = self.hypotheses.iter().map(|h| h.id.clone()).collect();
        let h = Hypothesis {
            id: next_id("H", &ids),
            statement: statement.into(),
            status: "proposed".into(),
            note: None,
        };
        self.hypotheses.push(h.clone());
        h
    }

    pub fn update_hypothesis(
        &mut self,
        id: &str,
        status: Option<String>,
        note: Option<String>,
    ) -> Result<Hypothesis, HarnessError> {
        let Some(h) = self.hypotheses.iter_mut().find(|h| h.id == id) else {
            return Err(HarnessError::new("notebook.missing", format!("hypothesis not found: {}", id)));
        };
        if let Some(st) = status {
            if !HYPOTHESIS_STATUSES.contains(&st.as_str()) {
                return Err(HarnessError::new("notebook.invalid", format!("invalid hypothesis status: {}", st)));
            }
            h.status = st;
        }
        if let Some(n) = note {
            h.note = Some(n);
        }
        Ok(h.clone())
    }

    pub fn add_lead(&mut self, lead: impl Into<String>, next_step: Option<String>) -> Lead {
        let ids: Vec<String> = self.leads.iter().map(|l| l.id.clone()).collect();
        let l = Lead {
            id: next_id("L", &ids),
            lead: lead.into(),
            non_evidence: true,
            next_step,
        };
        self.leads.push(l.clone());
        l
    }

    pub fn add_negative_result(
        &mut self,
        scope: impl Into<String>,
        query: impl Into<String>,
        result: impl Into<String>,
        author: impl Into<String>,
    ) -> NegativeResult {
        let n = NegativeResult {
            scope: scope.into(),
            query: query.into(),
            result: result.into(),
            author: author.into(),
        };
        self.negative_results.push(n.clone());
        n
    }

    pub fn add_finding(
        &mut self,
        ws_root: &Path,
        manifest: &Value,
        input: FindingInput,
    ) -> Result<Finding, HarnessError> {
        if !CATEGORIES.contains(&input.category.as_str()) {
            return Err(HarnessError::new(
                "finding.invalid",
                format!("invalid category: {} (expected OBSERVED|DERIVED|INFERRED|UNKNOWN)", input.category),
            ));
        }
        if !CONFIDENCES.contains(&input.confidence.as_str()) {
            return Err(HarnessError::new(
                "finding.invalid",
                format!("invalid confidence: {} (expected high|medium|low)", input.confidence),
            ));
        }
        let require_non_empty = input.category != "UNKNOWN";
        validate_evidence_list(
            ws_root,
            &self.session_id,
            manifest,
            &self.recorded_tool_calls,
            &input.evidence,
            require_non_empty,
        )?;
        let ids: Vec<String> = self.findings.iter().map(|f| f.id.clone()).collect();
        let finding = Finding {
            id: next_id("F-", &ids),
            summary: input.summary,
            category: input.category,
            confidence: input.confidence,
            addresses: input.addresses,
            evidence: input.evidence,
            verification: Verification::default(),
            created_by: input.created_by,
            created_at: now_iso(),
        };
        self.findings.push(finding.clone());
        Ok(finding)
    }

    pub fn verify_finding(
        &mut self,
        ws_root: &Path,
        manifest: &Value,
        finding_id: &str,
        status: &str,
        checked_by: &str,
        note: &str,
        checked_evidence: &[EvidenceRef],
    ) -> Result<Finding, HarnessError> {
        if !VERIFY_STATUSES.contains(&status) {
            return Err(HarnessError::new(
                "finding.invalid",
                format!("invalid verification status: {} (expected confirmed|downgraded|rejected)", status),
            ));
        }
        if status == "confirmed" && checked_evidence.is_empty() {
            return Err(bad_evidence("confirmed verification requires checked_evidence"));
        }
        validate_evidence_list(
            ws_root,
            &self.session_id,
            manifest,
            &self.recorded_tool_calls,
            checked_evidence,
            status == "confirmed",
        )?;
        let Some(finding) = self.findings.iter_mut().find(|f| f.id == finding_id) else {
            return Err(HarnessError::new("notebook.missing", format!("finding not found: {}", finding_id)));
        };
        let updated = Finding {
            verification: Verification {
                status: status.to_string(),
                checked_by: Some(checked_by.to_string()),
                note: Some(note.to_string()),
                checked_evidence: checked_evidence.to_vec(),
            },
            ..finding.clone()
        };
        *finding = updated.clone();
        self.save(ws_root)?;
        Ok(updated)
    }

    pub fn compact_snapshot(&self) -> Value {
        json!({
            "schema": self.schema,
            "goal": self.goal,
            "route": self.route,
            "playbook": self.playbook,
            "questions": self.questions.iter().map(|q| json!({
                "id": q.id, "question": q.question, "status": q.status, "answer": q.answer
            })).collect::<Vec<_>>(),
            "hypotheses": self.hypotheses.iter().map(|h| json!({
                "id": h.id, "statement": h.statement, "status": h.status, "note": h.note
            })).collect::<Vec<_>>(),
            "findings": self.findings.iter().map(|f| json!({
                "id": f.id,
                "summary": f.summary,
                "category": f.category,
                "confidence": f.confidence,
                "addresses": f.addresses,
                "verification": f.verification.status,
                "evidence": f.evidence.iter().map(|e| json!({"kind": e.kind, "ref": e.reference})).collect::<Vec<_>>()
            })).collect::<Vec<_>>(),
            "leads": self.leads.iter().map(|l| json!({
                "id": l.id, "lead": l.lead, "non_evidence": true, "next_step": l.next_step
            })).collect::<Vec<_>>(),
            "negative_results": self.negative_results.iter().map(|n| json!({
                "scope": n.scope, "query": n.query, "result": n.result, "author": n.author
            })).collect::<Vec<_>>()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_ws(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xa_harness_ledger_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("artifacts/harness/session-1/spills")).unwrap();
        fs::create_dir_all(dir.join("reports")).unwrap();
        dir
    }

    fn manifest() -> Value {
        json!({"stages": [{"id": "triage", "status": "ok"}]})
    }

    fn ev(kind: &str, reference: &str) -> EvidenceRef {
        EvidenceRef { kind: kind.into(), reference: reference.into(), note: None }
    }

    fn input(category: &str, evidence: Vec<EvidenceRef>) -> FindingInput {
        FindingInput {
            summary: "s".into(),
            category: category.into(),
            confidence: "high".into(),
            addresses: vec!["0x401000".into()],
            evidence,
            created_by: "static".into(),
        }
    }

    #[test]
    fn rejects_fake_evidence_and_accepts_real_refs() {
        let ws = temp_ws("gate");
        let man = manifest();
        fs::write(ws.join("artifacts/real.json"), "{}").unwrap();
        fs::write(ws.join("artifacts/harness/session-1/spills/0001-x.json"), "{}").unwrap();
        let mut nb = SessionNotebook::new("session-1", "sha", "goal", None, None);
        nb.record_tool_call("call-1");

        assert_eq!(nb.add_finding(&ws, &man, input("OBSERVED", vec![])).unwrap_err().code, "evidence.required");
        assert_eq!(nb.add_finding(&ws, &man, input("OBSERVED", vec![ev("artifact", "artifacts/nope.json")])).unwrap_err().code, "evidence.required");
        assert_eq!(nb.add_finding(&ws, &man, input("OBSERVED", vec![ev("va", "0x401000")])).unwrap_err().code, "evidence.required");
        assert_eq!(nb.add_finding(&ws, &man, input("OBSERVED", vec![ev("stage", "fake:stage")])).unwrap_err().code, "evidence.required");
        assert_eq!(nb.add_finding(&ws, &man, input("OBSERVED", vec![ev("query", "call-unknown")])).unwrap_err().code, "evidence.required");
        assert_eq!(nb.add_finding(&ws, &man, input("OBSERVED", vec![ev("spill", "artifacts/harness/session-1/spills/nope.json")])).unwrap_err().code, "evidence.required");
        assert_eq!(nb.add_finding(&ws, &man, input("OBSERVED", vec![ev("spill", "artifacts/real.json")])).unwrap_err().code, "evidence.required");

        let f = nb.add_finding(&ws, &man, input("OBSERVED", vec![ev("artifact", "artifacts/real.json"), ev("va", "0x401000")])).unwrap();
        assert_eq!(f.id, "F-1");
        assert_eq!(f.verification.status, "unverified");
        let f2 = nb.add_finding(&ws, &man, input("UNKNOWN", vec![])).unwrap();
        assert_eq!(f2.id, "F-2");
        let f3 = nb
            .add_finding(
                &ws,
                &man,
                input("DERIVED", vec![ev("stage", "triage"), ev("spill", "artifacts/harness/session-1/spills/0001-x.json"), ev("query", "call-1")]),
            )
            .unwrap();
        assert_eq!(f3.id, "F-3");

        assert!(nb
            .verify_finding(&ws, &man, "F-1", "confirmed", "verifier", "ok", &[]).unwrap_err().code == "evidence.required");
        assert!(nb
            .verify_finding(&ws, &man, "F-1", "bogus", "verifier", "ok", &[])
            .is_err());
        let v = nb
            .verify_finding(&ws, &man, "F-1", "confirmed", "verifier", "checked", &[ev("artifact", "artifacts/real.json")])
            .unwrap();
        assert_eq!(v.verification.status, "confirmed");
        let saved = SessionNotebook::load(&ws, "session-1").unwrap().unwrap();
        assert_eq!(saved.findings[0].verification.status, "confirmed");
        assert_eq!(saved.recorded_tool_calls.contains("call-1"), true);
        let _ = fs::remove_dir_all(&ws);
    }
}
