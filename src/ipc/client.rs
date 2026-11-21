use std::io::{BufReader, Write};

use zeroize::Zeroizing;

use crate::ipc::endpoint_address;
use crate::ipc::protocol::{IpcRequest, IpcResponse};
use crate::transport::{connect_local_endpoint, read_bounded_line};

const MAX_IPC_LINE_BYTES: usize = 2 * 1024 * 1024;

pub fn send(req: &IpcRequest) -> Result<IpcResponse, String> {
    let endpoint = endpoint_address()?;
    send_to(&endpoint, req)
}

pub(crate) fn send_to(endpoint: &str, req: &IpcRequest) -> Result<IpcResponse, String> {
    let mut stream = connect_local_endpoint(endpoint)
        .map_err(|e| format!("Failed to connect to daemon IPC: {e}"))?;

    let mut payload = Zeroizing::new(
        serde_json::to_string(req).map_err(|e| format!("Failed to encode IPC request: {e}"))?,
    );
    payload.push('\n');
    stream
        .write_all(payload.as_bytes())
        .map_err(|e| format!("Failed to send IPC request: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("Failed to flush IPC request: {e}"))?;

    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    read_bounded_line(&mut reader, &mut line, MAX_IPC_LINE_BYTES)
        .map_err(|e| format!("Failed to read IPC response: {e}"))?;

    serde_json::from_str(line.trim()).map_err(|e| format!("Failed to decode IPC response: {e}"))
}

pub fn is_daemon_running() -> bool {
    matches!(send(&IpcRequest::Ping), Ok(IpcResponse::Ok))
}
