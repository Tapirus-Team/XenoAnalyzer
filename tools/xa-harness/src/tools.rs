use crate::comm::AgentMailbox;
use crate::decode::{self, DecodePolicy, DecodeRequest};
use crate::engine::{ControlMessage, RuntimeBridge};
use crate::error::HarnessError;
use crate::ledger::{session_dir_rel, EvidenceRef, FindingInput, SessionNotebook};
use crate::llm::{ToolCall, ToolDef};
use crate::roles::{select_playbook, DomainKind, RoleSpec, SPECIALIST_ROLES};
use serde_json::{json, Map, Value};
use std::env;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

pub fn load_manifest(ws_root: &Path) -> Value {
    let path = ws_root.join("manifest.json");
    fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .unwrap_or_else(|| json!({"stages": []}))
}

fn schema_object(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required
    })
}

fn tool_description(name: &str) -> &'static str {
    match name {
        "workspace_status" => "Return workspace manifest summary: sample metadata, latest stage table, next actions, harness metadata.",
        "workspace_route" => "Return recommended next stages for the current workspace manifest.",
        "list_artifacts" => "List workspace artifacts/ and reports/ files with size and 12-char sha256 prefix (max 500 entries, truncated flag).",
        "read_artifact" => "Read a bounded slice of a workspace artifact. mode=text|hex, offset in bytes, limit max 65536; returns untrusted_content=true.",
        "write_artifact" => "Create or overwrite a UTF-8 text artifact under artifacts/ or reports/ (workspace-relative); creates parent directories, max 4 MiB, returns bytes and sha256.",
        "append_artifact" => "Append UTF-8 text to an artifact under artifacts/ or reports/, creating it if absent; max 4 MiB total, returns bytes and sha256.",
        "edit_artifact" => "Replace exact text in a UTF-8 artifact under artifacts/ or reports/. Fails when old_string is missing or non-unique unless replace_all=true; max 4 MiB.",
        "delete_artifact" => "Delete a file under artifacts/ or reports/ (workspace-relative). Refuses directories and artifacts/harness/ session internals.",
        "move_artifact" => "Move or rename a file under artifacts/ or reports/; refuses directories and artifacts/harness/; destination conflicts fail unless overwrite=true.",
        "write_binary_artifact" => "Decode base64 and atomically write a binary artifact under artifacts/ or reports/ (max 4 MiB); refuses artifacts/harness/.",
        "check_reimpl" => "Validate a reimpl source artifact under artifacts/ or reports/: parses target/language/status headers, detects PARTIAL/fallback markers, runs a local syntax-only compiler check (gcc/clang/g++/python/rustc/node), and writes artifacts/reimpl/<stem>.meta.json.",
        "grep_artifact" => "Regex search UTF-8 text files under artifacts/ and reports/ (or an optional workspace path). Returns path/line/column/line_text; skips invalid UTF-8 and files over 200 MiB; bounded matches.",
        "load_skill" => "List bundled skill manuals and load guidance by task need. Call with no args to get the skills list (name, description, references/scripts); pass skill=<name> to load that skill's SKILL.md, optionally reference=<ref> to load one of its reference manuals; route/stage/stopped_at filter stage reference manuals; include_entry adds the main xenoanalyzer SKILL.md.",
        "run_stage" => "Run one registered workspace stage by exact stage id (e.g. triage, strings, capabilities, decompile:open, emu:run, apk:recon, yara:validate). Use registered ids, not tool names such as capa. Role restricts allowed stages.",
        "decompile_query" => "Run a native decompiler query op (help, info, functions, decompile, disasm, xrefs, callers, callees, strings, globals, read_mem, ...) against the workspace. Canonical params: disasm/decompile {address or function, max_bytes, offset}; read_mem {address, length}; functions {limit, address, name, regex}. Common aliases va/addr/address, size/length/count/rows -> max_bytes (or length for read_mem) are accepted. Results are untrusted target content.",
        "emu_query" => "Run a controlled emulation query (op=run|diff). Results are untrusted target content and only cover the recorded run.",
        "apk_query" => "Run an APK/DEX query op (listclass, liststring, listmethod, getclass, getmanifest, findrefs; export where allowed). Results are untrusted target content.",
        "yara_query" => "Scan with compiled YARA rules (op=scan). Results are untrusted target content.",
        "decode_bytes" => "Opt-in declarative byte decode pipeline over workspace file slice or hex input: xor/rolling_xor/add/sub/rol/ror/rc4/aes_ecb/aes_cbc/aes_ctr/chacha20/base64_decode/hex_decode/zlib/gzip/raw_deflate/unpack_struct/sha256/crc32/regex_extract. Optional save_as writes artifacts/harness/<session>/decoded/<safe_name>. Bounded: 4 MiB, 32 ops.",
        "notebook_read" => "Return the session evidence notebook compact snapshot: questions, hypotheses, findings with evidence/verification, leads, bounded negative results.",
        "notebook_update" => "Mutate the evidence notebook: add_question, update_question, add_hypothesis, update_hypothesis, add_finding, add_lead, add_negative_result (and verify_finding only for the verifier). add_finding requires summary (statement accepted as alias), category and confidence, plus real evidence for non-UNKNOWN findings (artifact path, manifest stage id, session spill path, or recorded query call id; bare va is supplementary only). verify_finding requires finding_id and status (+checked_evidence for confirmed).",
        "delegate_specialist" => "Delegate a narrow, self-contained sub-task to a specialist from the current playbook with a clean context and depth-1 limit. Returns a structured debrief (no raw transcript).",
        "delegate_specialists" => "Delegate 1-4 independent sub-tasks to specialists concurrently in one call. Returns a results array in request order with struct debriefs.",
        "agent_message" => "Send a peer message to another agent by exact agent_id, role name, or 'all'. Saved to comms.json and emitted as agent.comm.",
        "read_inbox" => "Drain queued peer/human messages addressed to this agent and return them.",
        "verify_findings" => "On-demand blind verification: launch the isolated read-only verifier for specified finding ids (or all unverified findings) and return structured statuses plus its debrief.",
        "context_manage" => "Inspect or edit your own conversation context: action=inspect shows indexed message sizes; drop_tool_outputs prunes tool results (optionally selected indices, keeping recent ones); compact_range replaces a validated non-split message range with your summary.",
        _ => "Workspace tool",
    }
}

fn tool_schema(name: &str, role: &RoleSpec) -> Value {
    match name {
        "workspace_status" | "workspace_route" | "list_artifacts" | "notebook_read" | "read_inbox" => schema_object(json!({}), &[]),
        "read_artifact" => schema_object(
            json!({
                "path": {"type": "string", "description": "workspace-relative artifact path"},
                "mode": {"type": "string", "enum": ["text", "hex"], "default": "text"},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 65536, "default": 65536}
            }),
            &["path"],
        ),
        "write_artifact" | "append_artifact" => schema_object(
            json!({
                "path": {"type": "string", "description": "workspace-relative path under artifacts/ or reports/"},
                "content": {"type": "string", "description": "UTF-8 text content"}
            }),
            &["path", "content"],
        ),
        "edit_artifact" => schema_object(
            json!({
                "path": {"type": "string", "description": "workspace-relative path under artifacts/ or reports/"},
                "old_string": {"type": "string", "description": "exact text to replace"},
                "new_string": {"type": "string", "description": "replacement text (may be empty)"},
                "replace_all": {"type": "boolean", "default": false}
            }),
            &["path", "old_string", "new_string"],
        ),
        "check_reimpl" => schema_object(
            json!({
                "path": {"type": "string", "description": "workspace-relative source artifact under artifacts/ or reports/"},
                "target": {"type": "string", "description": "optional target function/address hint when the header omits target:"},
                "language": {"type": "string", "description": "optional language override (c, cpp, python, rust, javascript)"}
            }),
            &["path"],
        ),
        "delete_artifact" => schema_object(
            json!({
                "path": {"type": "string", "description": "workspace-relative artifact path under artifacts/ or reports/"}
            }),
            &["path"],
        ),
        "move_artifact" => schema_object(
            json!({
                "src": {"type": "string", "description": "source artifact path under artifacts/ or reports/"},
                "dst": {"type": "string", "description": "destination artifact path under artifacts/ or reports/"},
                "overwrite": {"type": "boolean", "default": false}
            }),
            &["src", "dst"],
        ),
        "write_binary_artifact" => schema_object(
            json!({
                "path": {"type": "string", "description": "workspace-relative artifact path under artifacts/ or reports/"},
                "data_base64": {"type": "string", "description": "base64-encoded binary content (max 4 MiB decoded)"}
            }),
            &["path", "data_base64"],
        ),
        "grep_artifact" => schema_object(
            json!({
                "pattern": {"type": "string", "description": "Rust regex pattern"},
                "path": {"type": "string", "description": "optional workspace-relative file or directory; default artifacts/ and reports/"},
                "case_sensitive": {"type": "boolean", "default": true},
                "max_matches": {"type": "integer", "minimum": 1, "maximum": 500, "default": 100}
            }),
            &["pattern"],
        ),
        "load_skill" => schema_object(
            json!({
                "skill": {"type": "string", "description": "bundled skill name from the skills list (e.g. vmprotect_devirt, virbox_devirt, themida_devirt, code_virtualizer_devirt)"},
                "reference": {"type": "string", "description": "optional reference manual name inside the selected skill (e.g. discovery)"},
                "route": {"type": "string"},
                "stage": {"type": "string"},
                "stopped_at": {"type": "string"},
                "include_entry": {"type": "boolean"}
            }),
            &[],
        ),
        "run_stage" => schema_object(
            json!({
                "stage": {
                    "type": "string",
                    "description": "exact registered stage id (e.g. capabilities, emu:run, decompile:open)"
                },
                "params": {"type": "object"}
            }),
            &["stage"],
        ),
        "decompile_query" => schema_object(
            json!({
                "op": {"type": "string"},
                "params": {
                    "type": "object",
                    "description": "canonical native decompile params: disasm/decompile {address|function, max_bytes, offset}; read_mem {address, length}; functions {limit, address, name, regex}. Aliases va/addr, size/count/rows accepted."
                }
            }),
            &["op"],
        ),
        "emu_query" | "apk_query" => schema_object(
            json!({
                "op": {"type": "string"},
                "params": {"type": "object"}
            }),
            &["op"],
        ),
        "yara_query" => schema_object(
            json!({
                "op": {"type": "string", "enum": ["scan"], "default": "scan"},
                "params": {"type": "object"}
            }),
            &[],
        ),
        "decode_bytes" => schema_object(
            json!({
                "input_path": {"type": "string"},
                "input_hex": {"type": "string"},
                "offset": {"type": "integer", "minimum": 0},
                "length": {"type": "integer", "minimum": 0},
                "save_as": {"type": "string"},
                "ops": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "op": {
                                "type": "string",
                                "enum": [
                                    "slice", "xor", "rolling_xor", "add", "sub", "rol", "ror",
                                    "rc4", "aes_ecb", "aes_cbc", "aes_ctr", "chacha20",
                                    "base64_decode", "hex_decode", "zlib_decompress",
                                    "gzip_decompress", "raw_deflate", "unpack_struct",
                                    "sha256", "crc32", "regex_extract"
                                ]
                            },
                            "key_hex": {"type": "string"},
                            "iv_hex": {"type": "string"},
                            "nonce_hex": {"type": "string"},
                            "counter": {"type": "integer"},
                            "seed": {"type": "integer"},
                            "step": {"type": "integer"},
                            "value": {"type": "integer"},
                            "bits": {"type": "integer"},
                            "max_matches": {"type": "integer"},
                            "pattern": {"type": "string"},
                            "decrypt": {"type": "boolean"},
                            "pkcs7": {"type": "boolean"},
                            "offset": {"type": "integer"},
                            "length": {"type": "integer"},
                            "format": {"type": "array", "items": {"type": "string"}}
                        },
                        "required": ["op"]
                    }
                }
            }),
            &[],
        ),
        "notebook_update" => {
            let mut schema = schema_object(
                json!({
                    "action": {
                        "type": "string",
                        "enum": role.notebook_actions.to_vec()
                    },
                    "question": {"type": "string"},
                    "scope": {"type": "string"},
                    "success_criteria": {"type": "string"},
                    "stop_condition": {"type": "string"},
                    "id": {"type": "string"},
                    "status": {"type": "string"},
                    "answer": {"type": "string"},
                    "statement": {
                        "type": "string",
                        "description": "add_hypothesis statement, or summary alias for add_finding"
                    },
                    "note": {"type": "string"},
                    "lead": {"type": "string"},
                    "next_step": {"type": "string"},
                    "query": {"type": "string"},
                    "result": {"type": "string"},
                    "summary": {
                        "type": "string",
                        "description": "add_finding summary; required for add_finding (statement is accepted as alias)"
                    },
                    "category": {"type": "string", "enum": ["OBSERVED", "DERIVED", "INFERRED", "UNKNOWN"]},
                    "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
                    "addresses": {"type": "array", "items": {"type": "string"}},
                    "evidence": {
                        "type": "array",
                        "description": "add_finding evidence; non-UNKNOWN findings require artifact/stage/spill/query refs (query must be a recorded tool call id, not a command string)",
                        "items": {
                            "type": "object",
                            "properties": {
                                "kind": {"type": "string", "enum": ["artifact", "stage", "spill", "query", "va"]},
                                "ref": {"type": "string"},
                                "note": {"type": "string"}
                            },
                            "required": ["kind", "ref"]
                        }
                    },
                    "finding_id": {
                        "type": "string",
                        "description": "verify_finding target finding id; ignored by add_finding"
                    },
                    "checked_evidence": {
                        "type": "array",
                        "description": "verify_finding evidence; confirmed requires non-empty real refs",
                        "items": {
                            "type": "object",
                            "properties": {
                                "kind": {"type": "string", "enum": ["artifact", "stage", "spill", "query", "va"]},
                                "ref": {"type": "string"},
                                "note": {"type": "string"}
                            },
                            "required": ["kind", "ref"]
                        }
                    }
                }),
                &["action"],
            );
            schema["description"] = json!("Per-action required fields: add_question=question; update_question=id; add_hypothesis=statement; update_hypothesis=id; add_lead=lead; add_negative_result=scope,query,result; add_finding=summary(or statement alias),category,confidence and non-empty evidence unless UNKNOWN; verify_finding=finding_id,status (+checked_evidence if confirmed).");
            schema
        }
        "delegate_specialist" => schema_object(
            json!({
                "specialist": {"type": "string", "enum": SPECIALIST_ROLES.to_vec()},
                "task": {"type": "string"}
            }),
            &["specialist", "task"],
        ),
        "delegate_specialists" => schema_object(
            json!({
                "tasks": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 4,
                    "items": {
                        "type": "object",
                        "properties": {
                            "specialist": {"type": "string", "enum": SPECIALIST_ROLES.to_vec()},
                            "task": {"type": "string"}
                        },
                        "required": ["specialist", "task"]
                    }
                }
            }),
            &["tasks"],
        ),
        "agent_message" => schema_object(
            json!({
                "to": {"type": "string", "description": "target agent_id, role name, or 'all'"},
                "topic": {"type": "string"},
                "body": {"type": "string"},
                "reply_to": {"type": "string"}
            }),
            &["to", "body"],
        ),
        "verify_findings" => schema_object(
            json!({
                "finding_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "optional finding ids to verify; default all unverified findings"
                }
            }),
            &[],
        ),
        "context_manage" => schema_object(
            json!({
                "action": {"type": "string", "enum": ["inspect", "drop_tool_outputs", "compact_range"]},
                "indices": {"type": "array", "items": {"type": "integer", "minimum": 0}},
                "keep_recent": {"type": "integer", "minimum": 0},
                "start_index": {"type": "integer", "minimum": 1},
                "end_index": {"type": "integer", "minimum": 1},
                "summary": {"type": "string"}
            }),
            &["action"],
        ),
        _ => schema_object(json!({}), &[]),
    }
}

pub fn tool_defs(role: &RoleSpec, allow_decode_script: bool) -> Vec<ToolDef> {
    role.tools
        .iter()
        .filter(|name| role.allows_tool(name, allow_decode_script))
        .map(|name| ToolDef {
            name: (*name).to_string(),
            description: tool_description(name).to_string(),
            input_schema: tool_schema(name, role),
        })
        .collect()
}

pub struct ToolContext<'a> {
    pub ws_root: &'a Path,
    pub session_id: &'a str,
    pub agent_id: &'a str,
    pub role: &'a RoleSpec,
    pub allow_decode_script: bool,
    pub allow_host_exec: bool,
    pub profile: &'a str,
    pub verify: bool,
    pub baseline: Option<&'a [String]>,
    pub tool_output_max_chars: usize,
    pub spill_seq: &'a AtomicUsize,
    pub stages_run: &'a Mutex<Vec<String>>,
    pub bridge: &'a dyn RuntimeBridge,
    pub notebook: &'a Mutex<SessionNotebook>,
    pub mailbox: &'a AgentMailbox,
    pub dynamic_allow_decode: &'a AtomicBool,
    pub dynamic_allow_host_exec: &'a AtomicBool,
}

pub struct ToolExecutor<'a> {
    pub ctx: ToolContext<'a>,
}

fn bad_args(msg: impl Into<String>) -> HarnessError {
    HarnessError::new("tool.bad_args", msg.into())
}

fn require_str(args: &Value, key: &str) -> Result<String, HarnessError> {
    match args.get(key).and_then(|v| v.as_str()) {
        Some(s) if !s.trim().is_empty() => Ok(s.to_string()),
        Some(_) => Err(bad_args(format!("argument {} must not be empty", key))),
        None => Err(bad_args(format!("missing required argument: {}", key))),
    }
}

fn require_any_str(args: &Value, key: &str) -> Result<String, HarnessError> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| bad_args(format!("missing required argument: {}", key)))
}

fn opt_str(args: &Value, key: &str) -> Option<String> {
    args.get(key).and_then(|v| v.as_str()).map(|s| s.to_string())
}

fn opt_usize(args: &Value, key: &str) -> Option<usize> {
    args.get(key).and_then(|v| v.as_u64()).map(|n| n as usize)
}

fn opt_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(|v| v.as_u64())
}

fn opt_object(args: &Value, key: &str) -> Result<Value, HarnessError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(json!({})),
        Some(Value::Object(map)) => Ok(Value::Object(map.clone())),
        Some(_) => Err(bad_args(format!("argument {} must be an object", key))),
    }
}

fn parse_evidence_list(args: &Value, key: &str) -> Result<Vec<EvidenceRef>, HarnessError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(v) => serde_json::from_value::<Vec<EvidenceRef>>(v.clone())
            .map_err(|e| bad_args(format!("invalid {}: {}", key, e))),
    }
}

fn parse_addresses(args: &Value) -> Result<Vec<String>, HarnessError> {
    match args.get("addresses") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(v) => serde_json::from_value::<Vec<String>>(v.clone())
            .map_err(|e| bad_args(format!("invalid addresses: {}", e))),
    }
}

fn decode_effective(flag: bool) -> bool {
    flag || env::var("XA_ALLOW_DECODE_SCRIPT").ok().as_deref() == Some("1")
}

impl<'a> ToolExecutor<'a> {
    pub fn execute(&mut self, call: &ToolCall) -> Value {
        self.ctx
            .notebook
            .lock()
            .unwrap()
            .record_tool_call(&call.id);
        let mut value = match self.dispatch(call) {
            Ok(v) => v,
            Err(e) => e.to_json_value(),
        };
        if matches!(
            call.name.as_str(),
            "read_artifact"
                | "decompile_query"
                | "emu_query"
                | "apk_query"
                | "yara_query"
                | "decode_bytes"
        ) {
            if let Some(obj) = value.as_object_mut() {
                obj.insert("untrusted_content".into(), json!(true));
            }
        }
        if value.get("ok").and_then(|v| v.as_bool()) != Some(false) {
            let explicit_skill = call.name == "load_skill"
                && call
                    .arguments
                    .get("skill")
                    .and_then(|v| v.as_str())
                    .is_some();
            let max = if explicit_skill {
                self.ctx.tool_output_max_chars.max(64_000)
            } else {
                self.ctx.tool_output_max_chars
            };
            let too_large = serde_json::to_string(&value)
                .map(|text| text.chars().count() > max)
                .unwrap_or(false);
            if too_large {
                let seq = self.ctx.spill_seq.fetch_add(1, Ordering::SeqCst) + 1;
                if let Ok(spilled) = crate::context::spill_if_large(
                    self.ctx.ws_root,
                    self.ctx.session_id,
                    seq,
                    &call.name,
                    &value,
                    max,
                ) {
                    value = spilled;
                }
            }
        }
        value
    }

    fn deny(&mut self, tool: &str, call_id: &str, message: String) -> HarnessError {
        let err = HarnessError::new("agent.tool_denied", message);
        self.ctx.bridge.emit_event(
            "agent.tool_denied",
            json!({
                "role": self.ctx.role.name,
                "agent_id": self.ctx.agent_id,
                "tool": tool,
                "call_id": call_id,
                "message": err.message
            }),
        );
        err
    }

    fn rpc(&mut self, action: &str, params: Value) -> Result<Value, HarnessError> {
        let mut result = self.ctx.bridge.invoke(action, params)?;
        if let Some(obj) = result.as_object_mut() {
            if !obj.contains_key("ok") {
                obj.insert("ok".into(), json!(true));
            }
        }
        Ok(result)
    }

    fn dispatch(&mut self, call: &ToolCall) -> Result<Value, HarnessError> {
        if let Some(err) = &call.parse_error {
            return Err(HarnessError::new(
                "tool.bad_args",
                format!("invalid tool arguments JSON: {}", err),
            ));
        }
        let allow_decode = decode_effective(self.ctx.allow_decode_script)
            || self.ctx.dynamic_allow_decode.load(Ordering::Acquire)
            || self.ctx.bridge.interactive();
        if !self.ctx.role.allows_tool(&call.name, allow_decode) {
            let msg = format!(
                "role {} is not allowed to use tool {}",
                self.ctx.role.name, call.name
            );
            return Err(self.deny(&call.name, &call.id, msg));
        }
        let args_owned = match &call.arguments {
            Value::Null => json!({}),
            Value::Object(map) => Value::Object(map.clone()),
            _ => {
                return Err(bad_args(
                    "tool arguments must be a JSON object",
                ))
            }
        };
        let args = &args_owned;
        match call.name.as_str() {
            "workspace_status" => self.rpc("workspace.status", json!({})),
            "workspace_route" => self.rpc("workspace.route", json!({})),
            "list_artifacts" => {
                let listing = crate::sandbox::list_artifacts(self.ctx.ws_root)?;
                let mut value = serde_json::to_value(listing)?;
                if let Some(obj) = value.as_object_mut() {
                    obj.insert("ok".into(), json!(true));
                }
                Ok(value)
            }
            "read_artifact" => {
                let path = require_str(args, "path")?;
                let mode = opt_str(args, "mode").unwrap_or_else(|| "text".into());
                if mode != "text" && mode != "hex" {
                    return Err(bad_args(format!("mode must be text or hex, got {}", mode)));
                }
                let offset = opt_u64(args, "offset").unwrap_or(0);
                let limit = opt_usize(args, "limit").unwrap_or(crate::sandbox::MAX_READ_LIMIT);
                crate::sandbox::read_artifact(self.ctx.ws_root, &path, &mode, offset, limit)
            }
            "write_artifact" => {
                let path = require_str(args, "path")?;
                let content = require_any_str(args, "content")?;
                crate::sandbox::write_artifact(self.ctx.ws_root, &path, &content, false)
            }
            "append_artifact" => {
                let path = require_str(args, "path")?;
                let content = require_any_str(args, "content")?;
                crate::sandbox::write_artifact(self.ctx.ws_root, &path, &content, true)
            }
            "edit_artifact" => {
                let path = require_str(args, "path")?;
                let old_string = require_str(args, "old_string")?;
                let new_string = require_any_str(args, "new_string")?;
                let replace_all = args.get("replace_all").and_then(|v| v.as_bool()).unwrap_or(false);
                crate::sandbox::edit_artifact(
                    self.ctx.ws_root,
                    &path,
                    &old_string,
                    &new_string,
                    replace_all,
                )
            }
            "delete_artifact" => {
                let path = require_str(args, "path")?;
                crate::sandbox::delete_artifact(self.ctx.ws_root, &path)
            }
            "move_artifact" => {
                let src = require_str(args, "src")?;
                let dst = require_str(args, "dst")?;
                let overwrite = args
                    .get("overwrite")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                crate::sandbox::move_artifact(self.ctx.ws_root, &src, &dst, overwrite)
            }
            "write_binary_artifact" => {
                let path = require_str(args, "path")?;
                let data_base64 = require_any_str(args, "data_base64")?;
                crate::sandbox::write_binary_artifact(self.ctx.ws_root, &path, &data_base64)
            }
            "check_reimpl" => {
                let path = require_str(args, "path")?;
                let target = opt_str(args, "target");
                let language = opt_str(args, "language");
                let result = crate::reimpl::check_artifact(
                    self.ctx.ws_root,
                    &path,
                    target.as_deref(),
                    language.as_deref(),
                )?;
                let mut value = serde_json::to_value(result)?;
                if let Some(obj) = value.as_object_mut() {
                    obj.insert("ok".into(), json!(true));
                }
                Ok(value)
            }
            "grep_artifact" => {
                let pattern = require_str(args, "pattern")?;
                let path = opt_str(args, "path");
                let case_sensitive = args
                    .get("case_sensitive")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let max_matches = opt_usize(args, "max_matches").unwrap_or(100);
                crate::sandbox::grep_artifacts(
                    self.ctx.ws_root,
                    &pattern,
                    path.as_deref(),
                    case_sensitive,
                    max_matches,
                )
            }
            "load_skill" => {
                let mut params = Map::new();
                if let Some(v) = opt_str(args, "skill") {
                    params.insert("skill".into(), json!(v));
                }
                if let Some(v) = opt_str(args, "reference") {
                    params.insert("reference".into(), json!(v));
                }
                if let Some(v) = opt_str(args, "route") {
                    params.insert("route".into(), json!(v));
                }
                if let Some(v) = opt_str(args, "stage") {
                    params.insert("stage".into(), json!(v));
                }
                if let Some(v) = opt_str(args, "stopped_at") {
                    params.insert("stopped_at".into(), json!(v));
                }
                if let Some(v) = args.get("include_entry").and_then(|v| v.as_bool()) {
                    params.insert("include_entry".into(), json!(v));
                }
                self.rpc("skill.load", Value::Object(params))
            }
            "run_stage" => {
                let requested = require_str(args, "stage")?;
                let stage = match requested.as_str() {
                    "capa" => "capabilities".to_string(),
                    _ => requested,
                };
                if !self.ctx.role.allows_stage(&stage) {
                    let msg = format!(
                        "role {} is not allowed to run stage {}",
                        self.ctx.role.name, stage
                    );
                    return Err(self.deny(&call.name, &call.id, msg));
                }
                let stage_params = opt_object(args, "params")?;
                let allow_host = self.ctx.allow_host_exec
                    || self.ctx.dynamic_allow_host_exec.load(Ordering::Acquire);
                let mut rpc_params = Map::new();
                rpc_params.insert("stage".into(), json!(stage));
                rpc_params.insert("params".into(), stage_params);
                rpc_params.insert("allow_host_exec".into(), json!(allow_host));
                rpc_params.insert("profile".into(), json!(self.ctx.profile));
                rpc_params.insert("verify".into(), json!(self.ctx.verify));
                if let Some(baseline) = self.ctx.baseline {
                    if !baseline.is_empty() {
                        rpc_params.insert("baseline".into(), json!(baseline));
                    }
                }
                self.ctx.stages_run.lock().unwrap().push(stage.clone());
                 let outcome = match self.rpc("stage.run", Value::Object(rpc_params.clone())) {
                    Ok(value) => Ok(value),
                    Err(err) => {
                        let host_gate = err.gate.as_deref() == Some("host_exec")
                            || err.code.contains("host_exec");
                        if host_gate && !allow_host && self.ctx.bridge.interactive() {
                            let request_id = format!("host-exec-{}", call.id);
                            let payload = json!({
                                "request_id": request_id,
                                "kind": "host_exec",
                                "role": self.ctx.role.name,
                                "agent_id": self.ctx.agent_id,
                                "tool": "run_stage",
                                "stage": stage.clone(),
                                "target": stage.clone(),
                                "message": err.message,
                                "scopes": ["once", "session"]
                            });
                            match self.ctx.bridge.wait_approval(&request_id, payload) {
                                Some(ControlMessage::ApprovalResponse {
                                    decision,
                                    scope,
                                    ..
                                }) if decision == "allow" || decision == "always" => {
                                    if matches!(scope.as_deref(), Some("session") | Some("always"))
                                    {
                                        self.ctx
                                            .dynamic_allow_host_exec
                                            .store(true, Ordering::Release);
                                    }
                                    rpc_params.insert("allow_host_exec".into(), json!(true));
                                    self.rpc("stage.run", Value::Object(rpc_params))
                                }
                                _ => Err(self.deny(
                                    &call.name,
                                    &call.id,
                                    format!("host_exec approval denied for stage {}", stage),
                                )),
                            }
                        } else {
                            Err(err)
                        }
                    }
                };
                match outcome {
                    Ok(value) => {
                        if (stage == "triage" || stage == "triage:dump")
                            && value.get("ok").and_then(|v| v.as_bool()) != Some(false)
                        {
                            self.refresh_route_after_stage();
                        }
                        Ok(value)
                    }
                    Err(err) => Err(err),
                }
            }
            "decompile_query" => {
                let op = require_str(args, "op")?;
                self.query_tool(DomainKind::Decompile, "decompile", &op, args, &call.id)
            }
            "emu_query" => {
                let op = require_str(args, "op")?;
                self.query_tool(DomainKind::Emu, "emu", &op, args, &call.id)
            }
            "apk_query" => {
                let op = require_str(args, "op")?;
                self.query_tool(DomainKind::Apk, "apk", &op, args, &call.id)
            }
            "yara_query" => {
                let op = opt_str(args, "op").unwrap_or_else(|| "scan".into());
                self.query_tool(DomainKind::Yara, "yara", &op, args, &call.id)
            }
            "decode_bytes" => {
                let request: DecodeRequest = serde_json::from_value(args.clone())
                    .map_err(|e| bad_args(format!("invalid decode_bytes arguments: {}", e)))?;
                let static_allow = decode_effective(self.ctx.allow_decode_script);
                let dynamic_allow = self.ctx.dynamic_allow_decode.load(Ordering::Acquire);
                let mut approved_once = false;
                if !static_allow && !dynamic_allow && self.ctx.bridge.interactive() {
                    let request_id = format!("decode-{}", call.id);
                    let target = args
                        .get("input_path")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                        .or_else(|| {
                            args.get("input_hex")
                                .and_then(|v| v.as_str())
                                .map(|s| format!("inline hex ({} chars)", s.len()))
                        })
                        .unwrap_or_else(|| "inline".to_string());
                    let payload = json!({
                        "request_id": request_id,
                        "kind": "decode_bytes",
                        "role": self.ctx.role.name,
                        "agent_id": self.ctx.agent_id,
                        "tool": "decode_bytes",
                        "target": target,
                        "message": "decode_bytes requires explicit approval in interactive mode",
                        "scopes": ["once", "session"]
                    });
                    match self.ctx.bridge.wait_approval(&request_id, payload) {
                        Some(ControlMessage::ApprovalResponse {
                            decision,
                            scope,
                            ..
                        }) if decision == "allow" || decision == "always" => {
                            if matches!(scope.as_deref(), Some("session") | Some("always")) {
                                self.ctx.dynamic_allow_decode.store(true, Ordering::Release);
                            }
                            approved_once = true;
                        }
                        _ => {
                            return Err(self.deny(
                                "decode_bytes",
                                &call.id,
                                "decode_bytes approval denied".into(),
                            ))
                        }
                    }
                }
                let policy = DecodePolicy {
                    allow_decode_script: static_allow || dynamic_allow || approved_once,
                };
                decode::run_decode(
                    self.ctx.ws_root,
                    self.ctx.session_id,
                    &policy,
                    &request,
                )
            }
            "notebook_read" => {
                let snapshot = self.ctx.notebook.lock().unwrap().compact_snapshot();
                Ok(json!({
                    "ok": true,
                    "notebook": snapshot,
                    "session_dir": session_dir_rel(self.ctx.session_id),
                    "hint": "findings are validated against workspace artifacts, manifest stages, session spills and recorded query call ids"
                }))
            }
            "notebook_update" => self.notebook_update(args, &call.id),
            "agent_message" => {
                let to = require_str(args, "to")?;
                let body = require_str(args, "body")?;
                let topic = opt_str(args, "topic").unwrap_or_else(|| "message".into());
                let reply_to = opt_str(args, "reply_to");
                let message = self.ctx.mailbox.send(
                    self.ctx.agent_id,
                    &to,
                    &topic,
                    &body,
                    reply_to.as_deref(),
                );
                self.ctx
                    .mailbox
                    .save(self.ctx.ws_root, self.ctx.session_id)?;
                self.ctx.bridge.emit_event(
                    "agent.comm",
                    json!({
                        "id": message.id,
                        "from": message.from,
                        "to": message.to,
                        "topic": message.topic,
                        "body": message.body,
                        "reply_to": message.reply_to,
                        "ts": message.ts,
                        "agent_id": self.ctx.agent_id,
                        "role": self.ctx.role.name
                    }),
                );
                Ok(json!({"ok": true, "message": message}))
            }
            "read_inbox" => {
                let messages = self.ctx.mailbox.drain_inbox(self.ctx.agent_id);
                Ok(json!({"ok": true, "messages": messages}))
            }
            "delegate_specialist" => Err(bad_args(
                "delegate_specialist must be handled by the orchestrator engine loop",
            )),
            "delegate_specialists" => Err(bad_args(
                "delegate_specialists must be handled by the orchestrator engine loop",
            )),
            "verify_findings" => Err(bad_args(
                "verify_findings must be handled by the engine loop",
            )),
            "context_manage" => Err(bad_args(
                "context_manage must be handled by the engine loop",
            )),
            other => Err(HarnessError::new(
                "tool.unknown",
                format!("unknown tool: {}", other),
            )),
        }
    }

    fn refresh_route_after_stage(&mut self) {
        let manifest = load_manifest(self.ctx.ws_root);
        let mut route: Option<String> = None;
        if let Some(stages) = manifest.get("stages").and_then(|s| s.as_array()) {
            for rec in stages {
                let id = rec.get("id").and_then(|v| v.as_str()).unwrap_or("");
                if id == "triage" || id == "triage:dump" {
                    if let Some(r) = rec
                        .get("data")
                        .and_then(|d| d.get("recommended_route"))
                        .and_then(|v| v.as_str())
                    {
                        route = Some(r.to_string());
                    }
                }
            }
        }
        let Some(route) = route else { return };
        let playbook = select_playbook(Some(&route));
        {
            let mut notebook = self.ctx.notebook.lock().unwrap();
            notebook.route = Some(route.clone());
            notebook.playbook = Some(playbook.name.clone());
            let _ = notebook.save(self.ctx.ws_root);
        }
        self.ctx.bridge.emit_event(
            "agent.route_updated",
            json!({
                "agent_id": self.ctx.agent_id,
                "role": self.ctx.role.name,
                "route": route,
                "playbook": playbook.name
            }),
        );
    }

    fn query_tool(
        &mut self,
        kind: DomainKind,
        domain: &str,
        op: &str,
        args: &Value,
        call_id: &str,
    ) -> Result<Value, HarnessError> {
        if !self.ctx.role.allows_query_op(kind, op) {
            let msg = format!(
                "role {} is not allowed to call {} op {}",
                self.ctx.role.name, domain, op
            );
            return Err(self.deny(&format!("{}_query", domain), call_id, msg));
        }
        let params = opt_object(args, "params")?;
        self.rpc(
            "query",
            json!({"domain": domain, "op": op, "params": params}),
        )
    }

    fn notebook_update(&mut self, args: &Value, call_id: &str) -> Result<Value, HarnessError> {
        let action = require_str(args, "action")?;
        if !self.ctx.role.allows_notebook_action(&action) {
            let msg = format!(
                "role {} is not allowed to call notebook_update action {}",
                self.ctx.role.name, action
            );
            return Err(self.deny("notebook_update", call_id, msg));
        }
        let ws_root = self.ctx.ws_root;
        let role_name = self.ctx.role.name;
        let agent_id = self.ctx.agent_id;
        let bridge = self.ctx.bridge;
        let (value, event_data) = {
            let mut notebook = self.ctx.notebook.lock().unwrap();
            let value = match action.as_str() {
                "add_question" => {
                    let question = require_str(args, "question")?;
                    let scope = opt_str(args, "scope").unwrap_or_default();
                    let success_criteria = opt_str(args, "success_criteria").unwrap_or_default();
                    let stop_condition = opt_str(args, "stop_condition").unwrap_or_default();
                    let q = notebook.add_question(question, scope, success_criteria, stop_condition);
                    Ok(json!({"ok": true, "question": q}))
                }
                "update_question" => {
                    let id = require_str(args, "id")?;
                    let status = opt_str(args, "status");
                    let answer = opt_str(args, "answer");
                    let q = notebook.update_question(&id, status, answer)?;
                    Ok(json!({"ok": true, "question": q}))
                }
                "add_hypothesis" => {
                    let statement = require_str(args, "statement")?;
                    let h = notebook.add_hypothesis(statement);
                    Ok(json!({"ok": true, "hypothesis": h}))
                }
                "update_hypothesis" => {
                    let id = require_str(args, "id")?;
                    let status = opt_str(args, "status");
                    let note = opt_str(args, "note");
                    let h = notebook.update_hypothesis(&id, status, note)?;
                    Ok(json!({"ok": true, "hypothesis": h}))
                }
                "add_lead" => {
                    let lead = require_str(args, "lead")?;
                    let next_step = opt_str(args, "next_step");
                    let l = notebook.add_lead(lead, next_step);
                    Ok(json!({"ok": true, "lead": l}))
                }
                "add_negative_result" => {
                    let scope = require_str(args, "scope")?;
                    let query = require_str(args, "query")?;
                    let result = require_str(args, "result")?;
                    let n = notebook.add_negative_result(scope, query, result, role_name);
                    Ok(json!({"ok": true, "negative_result": n}))
                }
                "add_finding" => {
                    let summary = opt_str(args, "summary")
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| opt_str(args, "statement").filter(|s| !s.trim().is_empty()))
                        .ok_or_else(|| {
                            bad_args("add_finding requires non-empty summary (or statement)")
                        })?;
                    let category = require_str(args, "category")?;
                    let confidence = require_str(args, "confidence")?;
                    let addresses = parse_addresses(args)?;
                    let evidence = parse_evidence_list(args, "evidence")?;
                    let manifest = load_manifest(ws_root);
                    let input = FindingInput {
                        summary,
                        category,
                        confidence,
                        addresses,
                        evidence,
                        created_by: role_name.to_string(),
                    };
                    let finding = notebook.add_finding(ws_root, &manifest, input)?;
                    Ok(json!({"ok": true, "finding": finding}))
                }
                "verify_finding" => {
                    let finding_id = require_str(args, "finding_id")?;
                    let status = require_str(args, "status")?;
                    let note = opt_str(args, "note").unwrap_or_default();
                    let checked_evidence = parse_evidence_list(args, "checked_evidence")?;
                    let manifest = load_manifest(ws_root);
                    let finding = notebook.verify_finding(
                        ws_root,
                        &manifest,
                        &finding_id,
                        &status,
                        role_name,
                        &note,
                        &checked_evidence,
                    )?;
                    Ok(json!({"ok": true, "finding": finding}))
                }
                other => Err(bad_args(format!("unknown notebook_update action: {}", other))),
            }?;
            notebook.save(ws_root)?;
            let item_id = value
                .pointer("/question/id")
                .or_else(|| value.pointer("/hypothesis/id"))
                .or_else(|| value.pointer("/lead/id"))
                .or_else(|| value.pointer("/finding/id"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    if action == "add_negative_result" {
                        format!("N-{}", notebook.negative_results.len())
                    } else {
                        String::new()
                    }
                });
            let summary = value
                .pointer("/question/question")
                .or_else(|| value.pointer("/hypothesis/statement"))
                .or_else(|| value.pointer("/lead/lead"))
                .or_else(|| value.pointer("/finding/summary"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| {
                    value.pointer("/negative_result").map(|nr| {
                        format!(
                            "{} | {}: {}",
                            nr.get("scope").and_then(|v| v.as_str()).unwrap_or(""),
                            nr.get("query").and_then(|v| v.as_str()).unwrap_or(""),
                            nr.get("result").and_then(|v| v.as_str()).unwrap_or("")
                        )
                    })
                })
                .unwrap_or_else(|| action.clone());
            let event_data = json!({
                "agent_id": agent_id,
                "role": role_name,
                "action": action,
                "item_id": item_id,
                "summary": summary,
                "data": value.clone()
            });
            (value, event_data)
        };
        bridge.emit_event("agent.notebook_update", event_data);
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roles::get_role;

    #[test]
    fn load_skill_tool_exposes_skill_and_reference() {
        let role = get_role("freehand").unwrap();
        let defs = tool_defs(&role, false);
        let def = defs.iter().find(|item| item.name == "load_skill").unwrap();
        assert!(def.description.contains("skill=<name>"));
        let props = &def.input_schema["properties"];
        assert!(props["skill"].is_object());
        assert!(props["reference"].is_object());
        assert!(props["route"].is_object());
        assert!(props["include_entry"].is_object());
    }
}
