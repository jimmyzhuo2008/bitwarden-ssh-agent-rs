use std::io::{self, BufRead, BufReader, BufWriter, Write};

use serde_json::{Map, Value, json};

use crate::agent::AgentServerStatus;
use crate::core::models::{McpSnapshot, SshKeyInfo, VaultState};
use crate::ipc::client;
use crate::ipc::protocol::{IpcRequest, IpcResponse};
use crate::transport::read_bounded_line;

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_MCP_LINE_BYTES: usize = 1024 * 1024;

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;

pub fn build_mcp_client_config_json(exe_path: &str) -> String {
    let config = json!({
        "mcpServers": {
            "bw-ssh-agent": {
                "command": exe_path,
                "args": ["mcp"]
            }
        }
    });
    serde_json::to_string_pretty(&config).unwrap_or_else(|_| "{}".to_string())
}

pub fn build_mcp_command_line(exe_path: &str) -> String {
    if exe_path.contains(' ') {
        format!("\"{exe_path}\" mcp")
    } else {
        format!("{exe_path} mcp")
    }
}

pub fn run_stdio() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = BufWriter::new(stdout.lock());
    serve_stdio(reader, writer, fetch_daemon_mcp_snapshot)
}

fn fetch_daemon_mcp_snapshot() -> Result<McpSnapshot, String> {
    match client::send(&IpcRequest::GetMcpSnapshot)? {
        IpcResponse::McpSnapshot(snapshot) => Ok(snapshot),
        IpcResponse::Error(err) if err.contains("unknown variant `GetMcpSnapshot`") => Err(
            "Running bw-ssh-agent daemon is an older build without MCP support. Quit and restart bw-ssh-agent to enable MCP."
                .to_string(),
        ),
        IpcResponse::Error(err) => Err(err),
        _ => Err("Unexpected IPC response from bw-ssh-agent daemon".to_string()),
    }
}

pub fn serve_stdio<R, W, F>(mut reader: R, mut writer: W, mut provider: F) -> Result<(), String>
where
    R: BufRead,
    W: Write,
    F: FnMut() -> Result<McpSnapshot, String>,
{
    let mut line = String::new();
    loop {
        let bytes = match read_bounded_line(&mut reader, &mut line, MAX_MCP_LINE_BYTES) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                let err_resp = jsonrpc_error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    "Invalid Request: line exceeded maximum allowed length".to_string(),
                );
                let encoded = serde_json::to_string(&err_resp)
                    .map_err(|err| format!("Failed encoding MCP response: {err}"))?;
                writer
                    .write_all(encoded.as_bytes())
                    .map_err(|err| format!("Failed writing MCP stdout: {err}"))?;
                writer
                    .write_all(b"\n")
                    .map_err(|err| format!("Failed writing MCP newline: {err}"))?;
                writer
                    .flush()
                    .map_err(|err| format!("Failed flushing MCP stdout: {err}"))?;
                break;
            }
            Err(e) => return Err(format!("Failed reading MCP stdin: {e}")),
        };
        if bytes == 0 {
            break;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(response) = handle_json_line(trimmed, &mut provider) {
            let encoded = serde_json::to_string(&response)
                .map_err(|e| format!("Failed encoding MCP response: {e}"))?;
            writer
                .write_all(encoded.as_bytes())
                .map_err(|e| format!("Failed writing MCP stdout: {e}"))?;
            writer
                .write_all(b"\n")
                .map_err(|e| format!("Failed writing MCP newline: {e}"))?;
            writer
                .flush()
                .map_err(|e| format!("Failed flushing MCP stdout: {e}"))?;
        }
    }
    Ok(())
}

fn handle_json_line<F>(line: &str, provider: &mut F) -> Option<Value>
where
    F: FnMut() -> Result<McpSnapshot, String>,
{
    let raw: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(err) => {
            return Some(jsonrpc_error(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                format!("Parse error: {err}"),
            ));
        }
    };

    let Some(obj) = raw.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: expected JSON object".to_string(),
        ));
    };

    let id = obj.get("id").cloned();
    let is_notification = id.is_none();

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return id.map(|req_id| {
            jsonrpc_error(
                req_id,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: jsonrpc must be \"2.0\"".to_string(),
            )
        });
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return id.map(|req_id| {
            jsonrpc_error(
                req_id,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: missing string method".to_string(),
            )
        });
    };

    let params = obj.get("params").cloned().unwrap_or(Value::Null);

    if is_notification {
        return None;
    }

    let req_id = id.unwrap();
    let response = match method {
        "initialize" => handle_initialize(req_id, &params),
        "ping" => jsonrpc_result(req_id, json!({})),
        "tools/list" => jsonrpc_result(req_id, json!({ "tools": tool_definitions() })),
        "tools/call" => handle_tools_call(req_id, &params, provider),
        _ => jsonrpc_error(
            req_id,
            JSONRPC_METHOD_NOT_FOUND,
            format!("Method not found: {method}"),
        ),
    };

    Some(response)
}

fn handle_initialize(id: Value, params: &Value) -> Value {
    let requested = params
        .as_object()
        .and_then(|o| o.get("protocolVersion"))
        .and_then(Value::as_str);

    let protocol_version = match requested {
        Some(v) if SUPPORTED_PROTOCOL_VERSIONS.contains(&v) => v,
        _ => DEFAULT_PROTOCOL_VERSION,
    };

    jsonrpc_result(
        id,
        json!({
            "protocolVersion": protocol_version,
            "capabilities": {
                "tools": {
                    "listChanged": false
                }
            },
            "serverInfo": {
                "name": "bw-ssh-agent",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": "Provides read-only access to SSH public keys managed by Bitwarden SSH Agent. Private keys are never exposed. To authenticate with a specific key via OpenSSH agent, write its public_key string to a temporary .pub file and invoke ssh with `-o IdentitiesOnly=yes -i <public_key.pub>` while the Bitwarden SSH Agent daemon is running."
        }),
    )
}

fn tool_definitions() -> Value {
    let read_only_annotations = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });

    json!([
        {
            "name": "get_agent_status",
            "description": "Check Bitwarden SSH Agent daemon status, MCP availability, vault lock state, pause state, loaded key count, and active SSH agent socket/pipe endpoint.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": read_only_annotations
        },
        {
            "name": "list_ssh_keys",
            "description": "List available SSH keys and their OpenSSH public keys from Bitwarden SSH Agent (read-only; private keys are never exposed). Use the returned public_key with `ssh -o IdentitiesOnly=yes -i <public_key.pub>` so OpenSSH requests signing from the agent.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Optional case-insensitive filter matching key name, id, fingerprint, or key type"
                    },
                    "key_type": {
                        "type": "string",
                        "description": "Optional case-insensitive filter on key type (for example: ssh-ed25519, ed25519, ssh-rsa, rsa)"
                    }
                },
                "additionalProperties": false
            },
            "annotations": read_only_annotations
        },
        {
            "name": "get_ssh_public_key",
            "description": "Retrieve a single SSH key's OpenSSH public key and metadata by id, name, or fingerprint (read-only; private keys are never exposed).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": {
                        "type": "string",
                        "description": "Bitwarden item ID of the SSH key"
                    },
                    "name": {
                        "type": "string",
                        "description": "SSH key display name in Bitwarden"
                    },
                    "fingerprint": {
                        "type": "string",
                        "description": "SHA256 fingerprint of the SSH key (for example: SHA256:...)"
                    }
                },
                "additionalProperties": false
            },
            "annotations": read_only_annotations
        }
    ])
}

fn handle_tools_call<F>(id: Value, params: &Value, provider: &mut F) -> Value
where
    F: FnMut() -> Result<McpSnapshot, String>,
{
    let Some(obj) = params.as_object() else {
        return jsonrpc_error(
            id,
            JSONRPC_INVALID_PARAMS,
            "Invalid params: expected object".to_string(),
        );
    };

    let Some(name) = obj.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(
            id,
            JSONRPC_INVALID_PARAMS,
            "Invalid params: missing tool name".to_string(),
        );
    };

    let args = match obj.get("arguments") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => {
            return jsonrpc_error(
                id,
                JSONRPC_INVALID_PARAMS,
                "Invalid params: arguments must be an object".to_string(),
            );
        }
    };

    let tool_result = match name {
        "get_agent_status" => tool_get_agent_status(provider),
        "list_ssh_keys" => tool_list_ssh_keys(&args, provider),
        "get_ssh_public_key" => tool_get_ssh_public_key(&args, provider),
        _ => {
            return jsonrpc_error(
                id,
                JSONRPC_INVALID_PARAMS,
                format!("Unknown tool: {name}"),
            );
        }
    };

    jsonrpc_result(id, tool_result)
}

fn extract_endpoint(status: &AgentServerStatus) -> (bool, Option<&str>, Option<&str>) {
    match status {
        AgentServerStatus::Listening { endpoint } => (true, Some(endpoint.as_str()), None),
        AgentServerStatus::Error { endpoint, message } => {
            (false, Some(endpoint.as_str()), Some(message.as_str()))
        }
        AgentServerStatus::Starting => (false, None, None),
    }
}

fn usage_hint(endpoint: Option<&str>) -> String {
    match endpoint {
        Some(ep) if ep.starts_with(r"\\.\pipe\") => format!(
            "Private keys are never exposed. Write public_key to a temporary .pub file and run `ssh -o IdentitiesOnly=yes -i <key.pub> <user>@<host>` (Windows SSH Agent pipe: {ep})."
        ),
        Some(ep) => format!(
            "Private keys are never exposed. Write public_key to a temporary .pub file and run `SSH_AUTH_SOCK=\"{ep}\" ssh -o IdentitiesOnly=yes -i <key.pub> <user>@<host>`."
        ),
        None => "Private keys are never exposed. Write public_key to a temporary .pub file and run `ssh -o IdentitiesOnly=yes -i <key.pub> <user>@<host>` while Bitwarden SSH Agent is listening.".to_string(),
    }
}

fn key_to_json(key: &SshKeyInfo) -> Value {
    json!({
        "id": key.id,
        "name": key.name,
        "key_type": key.key_type,
        "fingerprint": key.fingerprint,
        "public_key": key.public_key,
        "updated_at": key.updated_at.to_rfc3339(),
    })
}

fn tool_get_agent_status<F>(provider: &mut F) -> Value
where
    F: FnMut() -> Result<McpSnapshot, String>,
{
    let snap = match provider() {
        Ok(s) => s,
        Err(err) => {
            let outdated = err.contains("older build without MCP support");
            return tool_ok_json(json!({
                "daemon_running": outdated,
                "status": if outdated { "daemon_outdated" } else { "daemon_not_running" },
                "mcp_enabled": Value::Null,
                "vault_state": Value::Null,
                "agent_paused": Value::Null,
                "agent_listening": false,
                "agent_endpoint": Value::Null,
                "key_count": 0,
                "message": if outdated {
                    err
                } else {
                    format!("Bitwarden SSH Agent daemon is not reachable ({err}). Start bw-ssh-agent and unlock the vault first.")
                }
            }));
        }
    };

    let (agent_listening, agent_endpoint, agent_error) = extract_endpoint(&snap.agent_status);

    let (status, message) = if !snap.mcp_enabled {
        (
            "mcp_disabled",
            "MCP access is disabled in Bitwarden SSH Agent Settings.".to_string(),
        )
    } else if snap.vault_state == VaultState::LoggedOut {
        (
            "logged_out",
            "Bitwarden SSH Agent is logged out. Sign in via the desktop app to load SSH keys."
                .to_string(),
        )
    } else if snap.vault_state == VaultState::Locked {
        (
            "locked",
            "Bitwarden vault is locked. Unlock it in Bitwarden SSH Agent to access SSH keys."
                .to_string(),
        )
    } else if snap.agent_paused {
        (
            "paused",
            "SSH Agent is currently paused. Resume it in Bitwarden SSH Agent to allow key access."
                .to_string(),
        )
    } else if let Some(err) = agent_error {
        ("agent_error", format!("SSH Agent listener error: {err}"))
    } else if !agent_listening {
        (
            "agent_starting",
            "SSH Agent listener is starting.".to_string(),
        )
    } else {
        (
            "ready",
            format!(
                "Bitwarden SSH Agent is ready with {} SSH key(s) available.",
                snap.keys.len()
            ),
        )
    };

    let mut body = json!({
        "daemon_running": true,
        "status": status,
        "mcp_enabled": snap.mcp_enabled,
        "vault_state": snap.vault_state,
        "agent_paused": snap.agent_paused,
        "agent_listening": agent_listening,
        "agent_endpoint": agent_endpoint,
        "key_count": snap.keys.len(),
        "message": message,
    });
    if let Some(err) = agent_error {
        body["agent_error"] = Value::String(err.to_string());
    }
    tool_ok_json(body)
}

fn require_ready_snapshot<F>(provider: &mut F) -> Result<McpSnapshot, Value>
where
    F: FnMut() -> Result<McpSnapshot, String>,
{
    let snap = provider().map_err(|err| {
        if err.contains("older build without MCP support") {
            tool_error(err)
        } else {
            tool_error(format!(
                "Bitwarden SSH Agent daemon is not running or unreachable ({err}). Start bw-ssh-agent and unlock the vault first."
            ))
        }
    })?;

    if !snap.mcp_enabled {
        return Err(tool_error(
            "MCP access is disabled in Bitwarden SSH Agent Settings. Enable MCP in Settings to allow listing SSH public keys."
                .to_string(),
        ));
    }

    match snap.vault_state {
        VaultState::LoggedOut => {
            return Err(tool_error(
                "Bitwarden SSH Agent is logged out. Please sign in to Bitwarden first."
                    .to_string(),
            ));
        }
        VaultState::Locked => {
            return Err(tool_error(
                "Bitwarden vault is locked. Please unlock Bitwarden SSH Agent first.".to_string(),
            ));
        }
        VaultState::Unlocked => {}
    }

    if snap.agent_paused {
        return Err(tool_error(
            "Bitwarden SSH Agent is currently paused. Resume the agent to access SSH keys."
                .to_string(),
        ));
    }

    Ok(snap)
}

fn optional_trimmed_str<'a>(args: &'a Map<String, Value>, field: &str) -> Result<Option<&'a str>, Value> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed))
            }
        }
        Some(_) => Err(tool_error(format!(
            "Invalid argument `{field}`: expected string."
        ))),
    }
}

fn tool_list_ssh_keys<F>(args: &Map<String, Value>, provider: &mut F) -> Value
where
    F: FnMut() -> Result<McpSnapshot, String>,
{
    let query = match optional_trimmed_str(args, "query") {
        Ok(v) => v.map(str::to_ascii_lowercase),
        Err(err) => return err,
    };
    let key_type = match optional_trimmed_str(args, "key_type") {
        Ok(v) => v.map(str::to_ascii_lowercase),
        Err(err) => return err,
    };

    let snap = match require_ready_snapshot(provider) {
        Ok(s) => s,
        Err(err) => return err,
    };

    let total_count = snap.keys.len();
    let matched: Vec<Value> = snap
        .keys
        .iter()
        .filter(|k| {
            let q_ok = query.as_ref().is_none_or(|q| {
                k.name.to_ascii_lowercase().contains(q)
                    || k.id.to_ascii_lowercase().contains(q)
                    || k.fingerprint.to_ascii_lowercase().contains(q)
                    || k.key_type.to_ascii_lowercase().contains(q)
            });
            let t_ok = key_type
                .as_ref()
                .is_none_or(|t| k.key_type.to_ascii_lowercase().contains(t));
            q_ok && t_ok
        })
        .map(key_to_json)
        .collect();

    let (_, agent_endpoint, _) = extract_endpoint(&snap.agent_status);

    tool_ok_json(json!({
        "status": "ready",
        "agent_endpoint": agent_endpoint,
        "total_count": total_count,
        "count": matched.len(),
        "keys": matched,
        "usage_hint": usage_hint(agent_endpoint),
    }))
}

fn tool_get_ssh_public_key<F>(args: &Map<String, Value>, provider: &mut F) -> Value
where
    F: FnMut() -> Result<McpSnapshot, String>,
{
    let id = match optional_trimmed_str(args, "id") {
        Ok(v) => v,
        Err(err) => return err,
    };
    let name = match optional_trimmed_str(args, "name") {
        Ok(v) => v,
        Err(err) => return err,
    };
    let fingerprint = match optional_trimmed_str(args, "fingerprint") {
        Ok(v) => v,
        Err(err) => return err,
    };

    if id.is_none() && name.is_none() && fingerprint.is_none() {
        return tool_error(
            "At least one of `id`, `name`, or `fingerprint` must be provided.".to_string(),
        );
    }

    let snap = match require_ready_snapshot(provider) {
        Ok(s) => s,
        Err(err) => return err,
    };

    let candidates: Vec<&SshKeyInfo> = snap
        .keys
        .iter()
        .filter(|k| id.is_none_or(|want| k.id == want))
        .filter(|k| fingerprint.is_none_or(|want| k.fingerprint.eq_ignore_ascii_case(want)))
        .collect();

    let matches: Vec<&SshKeyInfo> = if let Some(want_name) = name {
        let exact: Vec<&SshKeyInfo> = candidates
            .iter()
            .copied()
            .filter(|k| k.name == want_name)
            .collect();
        if !exact.is_empty() {
            exact
        } else {
            candidates
                .into_iter()
                .filter(|k| k.name.eq_ignore_ascii_case(want_name))
                .collect()
        }
    } else {
        candidates
    };

    match matches.as_slice() {
        [] => tool_error("No matching SSH key found in unlocked Bitwarden vault.".to_string()),
        [key] => {
            let (_, agent_endpoint, _) = extract_endpoint(&snap.agent_status);
            tool_ok_json(json!({
                "key": key_to_json(key),
                "agent_endpoint": agent_endpoint,
                "ssh_usage": usage_hint(agent_endpoint),
            }))
        }
        many => {
            let summary: Vec<String> = many
                .iter()
                .map(|k| format!("{} (id={}, fingerprint={})", k.name, k.id, k.fingerprint))
                .collect();
            tool_error(format!(
                "Multiple SSH keys matched. Please specify `id` or `fingerprint` to disambiguate: {}",
                summary.join("; ")
            ))
        }
    }
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn tool_ok_json(payload: Value) -> Value {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
    json!({
        "content": [
            {
                "type": "text",
                "text": text,
            }
        ],
        "isError": false
    })
}

fn tool_error(message: String) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": message,
            }
        ],
        "isError": true
    })
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;

    fn sample_keys() -> Vec<SshKeyInfo> {
        vec![
            SshKeyInfo {
                id: "item-1".to_string(),
                name: "prod-bastion".to_string(),
                key_type: "ssh-ed25519".to_string(),
                fingerprint: "SHA256:AAA111".to_string(),
                public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIProd prod-bastion".to_string(),
                updated_at: Utc::now(),
            },
            SshKeyInfo {
                id: "item-2".to_string(),
                name: "github-work".to_string(),
                key_type: "ssh-rsa".to_string(),
                fingerprint: "SHA256:BBB222".to_string(),
                public_key: "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQWork github-work".to_string(),
                updated_at: Utc::now(),
            },
        ]
    }

    fn ready_snapshot() -> McpSnapshot {
        McpSnapshot {
            mcp_enabled: true,
            vault_state: VaultState::Unlocked,
            agent_paused: false,
            agent_status: AgentServerStatus::Listening {
                endpoint: r"\\.\pipe\openssh-ssh-agent".to_string(),
            },
            keys: sample_keys(),
        }
    }

    fn run_lines<F>(lines: &[&str], mut provider: F) -> Vec<Value>
    where
        F: FnMut() -> Result<McpSnapshot, String>,
    {
        let input = format!("{}\n", lines.join("\n"));
        let mut output = Vec::new();
        serve_stdio(input.as_bytes(), &mut output, &mut provider).unwrap();
        let text = String::from_utf8(output).unwrap();
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect()
    }

    #[test]
    fn initialize_notifications_ping_and_tools_list() {
        let responses = run_lines(
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
            ],
            || Ok(ready_snapshot()),
        );

        assert_eq!(responses.len(), 3);
        assert_eq!(responses[0]["id"], 1);
        assert_eq!(responses[0]["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(responses[0]["result"]["serverInfo"]["name"], "bw-ssh-agent");

        assert_eq!(responses[1]["id"], 2);
        assert_eq!(responses[1]["result"], json!({}));

        assert_eq!(responses[2]["id"], 3);
        let tools = responses[2]["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 3);
        let names: Vec<&str> = tools
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec!["get_agent_status", "list_ssh_keys", "get_ssh_public_key"]
        );
    }

    #[test]
    fn list_and_get_ssh_keys_return_only_public_keys() {
        let responses = run_lines(
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_ssh_keys","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_ssh_keys","arguments":{"query":"prod","key_type":"ed25519"}}}"#,
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_ssh_public_key","arguments":{"name":"GITHUB-WORK"}}}"#,
            ],
            || Ok(ready_snapshot()),
        );

        assert_eq!(responses.len(), 3);

        assert_eq!(responses[0]["result"]["isError"], false);
        let text0 = responses[0]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!text0.contains("PRIVATE KEY"));
        let body0: Value = serde_json::from_str(text0).unwrap();
        assert_eq!(body0["total_count"], 2);
        assert_eq!(body0["count"], 2);
        assert_eq!(body0["agent_endpoint"], r"\\.\pipe\openssh-ssh-agent");

        let body1: Value = serde_json::from_str(
            responses[1]["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(body1["total_count"], 2);
        assert_eq!(body1["count"], 1);
        assert_eq!(body1["keys"][0]["id"], "item-1");

        let body2: Value = serde_json::from_str(
            responses[2]["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(body2["key"]["id"], "item-2");
        assert_eq!(body2["key"]["fingerprint"], "SHA256:BBB222");
        assert!(
            body2["key"]["public_key"]
                .as_str()
                .unwrap()
                .starts_with("ssh-rsa ")
        );
    }

    #[test]
    fn handles_disabled_locked_paused_and_offline_states() {
        let offline = run_lines(
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_agent_status"}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_ssh_keys"}}"#,
            ],
            || Err("connection refused".to_string()),
        );
        let status_body: Value = serde_json::from_str(
            offline[0]["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(status_body["daemon_running"], false);
        assert_eq!(status_body["status"], "daemon_not_running");
        assert_eq!(offline[1]["result"]["isError"], true);

        let mut disabled_snap = ready_snapshot();
        disabled_snap.mcp_enabled = false;
        disabled_snap.keys.clear();
        let disabled = run_lines(
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_agent_status"}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_ssh_keys"}}"#,
            ],
            move || Ok(disabled_snap.clone()),
        );
        let disabled_status: Value = serde_json::from_str(
            disabled[0]["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(disabled_status["status"], "mcp_disabled");
        assert_eq!(disabled[1]["result"]["isError"], true);

        let mut locked_snap = ready_snapshot();
        locked_snap.vault_state = VaultState::Locked;
        locked_snap.keys.clear();
        let locked = run_lines(
            &[r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_ssh_keys"}}"#],
            move || Ok(locked_snap.clone()),
        );
        assert_eq!(locked[0]["result"]["isError"], true);
        assert!(
            locked[0]["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("locked")
        );

        let mut paused_snap = ready_snapshot();
        paused_snap.agent_paused = true;
        paused_snap.keys.clear();
        let paused = run_lines(
            &[r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_ssh_keys"}}"#],
            move || Ok(paused_snap.clone()),
        );
        assert_eq!(paused[0]["result"]["isError"], true);
        assert!(
            paused[0]["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("paused")
        );
    }

    #[test]
    fn get_ssh_public_key_disambiguates_duplicates_and_validates_errors() {
        let mut dup_snap = ready_snapshot();
        dup_snap.keys.push(SshKeyInfo {
            id: "item-3".to_string(),
            name: "prod-bastion".to_string(),
            key_type: "ssh-ed25519".to_string(),
            fingerprint: "SHA256:CCC333".to_string(),
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIProd2 prod-bastion".to_string(),
            updated_at: Utc::now(),
        });

        let responses = run_lines(
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_ssh_public_key","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_ssh_public_key","arguments":{"name":"prod-bastion"}}}"#,
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_ssh_public_key","arguments":{"name":"prod-bastion","fingerprint":"SHA256:CCC333"}}}"#,
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"unknown_tool"}}"#,
                r#"{"jsonrpc":"2.0","id":5,"method":"unknown/method"}"#,
                r#"not valid json"#,
            ],
            move || Ok(dup_snap.clone()),
        );

        assert_eq!(responses[0]["result"]["isError"], true);
        assert_eq!(responses[1]["result"]["isError"], true);
        assert!(
            responses[1]["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Multiple SSH keys matched")
        );
        assert_eq!(responses[2]["result"]["isError"], false);
        let body2: Value = serde_json::from_str(
            responses[2]["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(body2["key"]["id"], "item-3");

        assert_eq!(responses[3]["error"]["code"], JSONRPC_INVALID_PARAMS);
        assert_eq!(responses[4]["error"]["code"], JSONRPC_METHOD_NOT_FOUND);
        assert_eq!(responses[5]["error"]["code"], JSONRPC_PARSE_ERROR);
    }

    #[test]
    fn builds_valid_mcp_client_config_json_for_windows_paths() {
        let json_str = build_mcp_client_config_json(r"C:\Program Files\bw-ssh-agent\bw-ssh-agent.exe");
        let parsed: Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(
            parsed["mcpServers"]["bw-ssh-agent"]["command"],
            r"C:\Program Files\bw-ssh-agent\bw-ssh-agent.exe"
        );
        assert_eq!(parsed["mcpServers"]["bw-ssh-agent"]["args"], json!(["mcp"]));
        assert_eq!(
            build_mcp_command_line(r"C:\Program Files\bw-ssh-agent\bw-ssh-agent.exe"),
            "\"C:\\Program Files\\bw-ssh-agent\\bw-ssh-agent.exe\" mcp"
        );
    }

    #[test]
    fn rejects_invalid_jsonrpc_and_invalid_tool_arguments() {
        let responses = run_lines(
            &[
                r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":123}"#,
                r#"[]"#,
                r#"{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_ssh_keys","arguments":"bad"}}"#,
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"list_ssh_keys","arguments":{"query":123}}}"#,
            ],
            || Ok(ready_snapshot()),
        );

        assert_eq!(responses[0]["error"]["code"], JSONRPC_INVALID_REQUEST);
        assert_eq!(responses[1]["error"]["code"], JSONRPC_INVALID_REQUEST);
        assert_eq!(responses[2]["error"]["code"], JSONRPC_INVALID_REQUEST);
        assert_eq!(responses[3]["result"]["protocolVersion"], DEFAULT_PROTOCOL_VERSION);
        assert_eq!(responses[4]["error"]["code"], JSONRPC_INVALID_PARAMS);
        assert_eq!(responses[5]["result"]["isError"], true);
    }

    #[test]
    fn rejects_oversized_mcp_line_gracefully() {
        let oversized = format!("{}\n", "x".repeat(MAX_MCP_LINE_BYTES + 10));
        let mut output = Vec::new();
        serve_stdio(oversized.as_bytes(), &mut output, || Ok(ready_snapshot())).unwrap();
        let text = String::from_utf8(output).unwrap();
        let resp: Value = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(resp["error"]["code"], JSONRPC_INVALID_REQUEST);
    }

    #[test]
    fn get_ssh_public_key_by_id_and_fingerprint_and_daemon_outdated_status() {
        let responses = run_lines(
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_ssh_public_key","arguments":{"id":"item-1"}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_ssh_public_key","arguments":{"fingerprint":"sha256:bbb222"}}}"#,
            ],
            || Ok(ready_snapshot()),
        );
        assert_eq!(responses[0]["result"]["isError"], false);
        let b0: Value =
            serde_json::from_str(responses[0]["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(b0["key"]["name"], "prod-bastion");

        assert_eq!(responses[1]["result"]["isError"], false);
        let b1: Value =
            serde_json::from_str(responses[1]["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(b1["key"]["id"], "item-2");

        let outdated = run_lines(
            &[r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_agent_status"}}"#],
            || Err("Running bw-ssh-agent daemon is an older build without MCP support.".to_string()),
        );
        let out_body: Value =
            serde_json::from_str(outdated[0]["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(out_body["daemon_running"], true);
        assert_eq!(out_body["status"], "daemon_outdated");
    }
}
