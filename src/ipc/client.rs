use std::io::{BufRead, BufReader, Write};

use interprocess::local_socket::Stream;
use interprocess::local_socket::prelude::*;

use crate::ipc::endpoint_name;
use crate::ipc::protocol::{IpcRequest, IpcResponse};

pub fn send(req: &IpcRequest) -> Result<IpcResponse, String> {
    let name = endpoint_name()?;
    let mut stream =
        Stream::connect(name).map_err(|e| format!("Failed to connect to daemon IPC: {e}"))?;

    let mut payload =
        serde_json::to_string(req).map_err(|e| format!("Failed to encode IPC request: {e}"))?;
    payload.push('\n');
    stream
        .write_all(payload.as_bytes())
        .map_err(|e| format!("Failed to send IPC request: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("Failed to flush IPC request: {e}"))?;

    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    reader
        .read_line(&mut line)
        .map_err(|e| format!("Failed to read IPC response: {e}"))?;

    serde_json::from_str(line.trim()).map_err(|e| format!("Failed to decode IPC response: {e}"))
}

pub fn is_daemon_running() -> bool {
    matches!(send(&IpcRequest::Ping), Ok(IpcResponse::Ok))
}
