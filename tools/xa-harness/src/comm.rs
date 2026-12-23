use crate::error::HarnessError;
use crate::ledger::session_dir_rel;
use crate::sandbox::{ensure_under, now_iso, write_json_atomic};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentCommMessage {
    pub id: String,
    pub from: String,
    pub to: String,
    pub topic: String,
    pub body: String,
    pub reply_to: Option<String>,
    pub ts: String,
}

#[derive(Default)]
struct MailboxInner {
    seq: usize,
    history: Vec<AgentCommMessage>,
    inboxes: HashMap<String, VecDeque<AgentCommMessage>>,
    registered: HashSet<String>,
}

#[derive(Default)]
pub struct AgentMailbox {
    inner: Mutex<MailboxInner>,
}

impl AgentMailbox {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, agent_id: &str) {
        if agent_id.trim().is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        inner.registered.insert(agent_id.to_string());
        if let Some((role, _)) = agent_id.split_once('#') {
            if let Some(pending) = inner.inboxes.remove(role) {
                let inbox = inner.inboxes.entry(agent_id.to_string()).or_default();
                for msg in pending {
                    inbox.push_back(msg);
                }
            }
        }
    }

    pub fn send(
        &self,
        from: &str,
        to: &str,
        topic: &str,
        body: &str,
        reply_to: Option<&str>,
    ) -> AgentCommMessage {
        let mut inner = self.inner.lock().unwrap();
        inner.seq += 1;
        let message = AgentCommMessage {
            id: format!("M-{}", inner.seq),
            from: from.to_string(),
            to: to.to_string(),
            topic: topic.to_string(),
            body: body.to_string(),
            reply_to: reply_to.map(|s| s.to_string()),
            ts: now_iso(),
        };
        inner.history.push(message.clone());
        let mut recipients: Vec<String> = Vec::new();
        if to == "all" {
            let mut registered: Vec<String> = inner.registered.iter().cloned().collect();
            registered.sort();
            for id in registered {
                if id != from {
                    recipients.push(id);
                }
            }
        } else {
            if inner.registered.contains(to) {
                recipients.push(to.to_string());
            }
            if !to.contains('#') {
                let mut matching: Vec<String> = inner
                    .registered
                    .iter()
                    .filter(|id| id.split_once('#').map(|(role, _)| role) == Some(to))
                    .cloned()
                    .collect();
                matching.sort();
                for id in matching {
                    if !recipients.contains(&id) {
                        recipients.push(id);
                    }
                }
            }
            if recipients.is_empty() {
                recipients.push(to.to_string());
            }
        }
        for recipient in recipients {
            inner
                .inboxes
                .entry(recipient)
                .or_default()
                .push_back(message.clone());
        }
        message
    }

    pub fn drain_inbox(&self, agent_id: &str) -> Vec<AgentCommMessage> {
        let mut inner = self.inner.lock().unwrap();
        inner
            .inboxes
            .remove(agent_id)
            .map(|queue| queue.into_iter().collect())
            .unwrap_or_default()
    }

    pub fn history(&self) -> Vec<AgentCommMessage> {
        self.inner.lock().unwrap().history.clone()
    }

    pub fn save(&self, ws_root: &Path, session_id: &str) -> Result<(), HarnessError> {
        let rel = format!("{}/comms.json", session_dir_rel(session_id));
        let path = ensure_under(ws_root, &rel)?;
        let inner = self.inner.lock().unwrap();
        write_json_atomic(
            &path,
            &json!({
                "schema": 1,
                "session_id": session_id,
                "messages": inner.history,
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_ws(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xa_harness_comm_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn routes_exact_role_and_broadcast_messages() {
        let ws = temp_ws("route");
        let mailbox = AgentMailbox::new();
        mailbox.register("orchestrator");
        mailbox.register("static#1");
        mailbox.register("dynamic#2");
        let direct = mailbox.send("static#1", "dynamic#2", "ping", "hello", None);
        assert_eq!(direct.id, "M-1");
        let dynamic_inbox = mailbox.drain_inbox("dynamic#2");
        assert_eq!(dynamic_inbox.len(), 1);
        assert_eq!(dynamic_inbox[0].body, "hello");
        let role_msg = mailbox.send("orchestrator", "static", "task", "check", Some("M-1"));
        assert!(role_msg.reply_to.as_deref() == Some("M-1"));
        assert_eq!(mailbox.drain_inbox("static#1").len(), 1);
        let broadcast = mailbox.send("orchestrator", "all", "note", "sync", None);
        assert_eq!(broadcast.id, "M-3");
        assert_eq!(mailbox.drain_inbox("static#1").len(), 1);
        assert_eq!(mailbox.drain_inbox("dynamic#2").len(), 1);
        assert!(mailbox.drain_inbox("orchestrator").is_empty());
        mailbox.save(&ws, "sess-comm").unwrap();
        let saved: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(ws.join("artifacts/harness/sess-comm/comms.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(saved["messages"].as_array().unwrap().len(), 3);
        assert_eq!(mailbox.history().len(), 3);
        let _ = fs::remove_dir_all(&ws);
    }
}
