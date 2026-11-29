use serde_json::json;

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
