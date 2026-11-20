use std::io::{BufRead, BufReader, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use interprocess::local_socket::ListenerOptions;
use interprocess::local_socket::prelude::*;

use crate::ipc::endpoint_name;
use crate::ipc::protocol::{IpcRequest, IpcResponse};

pub fn start_server<F>(shutdown: Arc<AtomicBool>, handler: Arc<F>) -> Result<(), String>
where
    F: Fn(IpcRequest) -> IpcResponse + Send + Sync + 'static,
{
    #[cfg(not(target_os = "windows"))]
    {
        let sock = crate::ipc::unix_socket_path();
        let _ = std::fs::remove_file(sock);
    }

    let name = endpoint_name()?;
    let listener = ListenerOptions::new()
        .name(name)
        .create_sync()
        .map_err(|e| format!("Failed to bind local IPC server: {e}"))?;

    thread::Builder::new()
        .name("ipc-server".to_string())
        .spawn(move || {
            for conn in listener.incoming() {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(stream) = conn else {
                    continue;
                };
                let handler = Arc::clone(&handler);
                thread::spawn(move || {
                    handle_connection(stream, &*handler);
                });
            }
        })
        .map_err(|e| format!("Failed to spawn IPC server thread: {e}"))?;

    Ok(())
}

fn handle_connection<F>(mut stream: interprocess::local_socket::Stream, handler: &F)
where
    F: Fn(IpcRequest) -> IpcResponse,
{
    let mut line = String::new();
    {
        let mut reader = BufReader::new(&mut stream);
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
            return;
        }
    }

    let response = match serde_json::from_str::<IpcRequest>(line.trim()) {
        Ok(req) => handler(req),
        Err(e) => IpcResponse::Error(format!("Invalid IPC payload: {e}")),
    };

    if let Ok(mut encoded) = serde_json::to_string(&response) {
        encoded.push('\n');
        let _ = stream.write_all(encoded.as_bytes());
        let _ = stream.flush();
    }
}
