use std::io::{BufReader, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;

use zeroize::Zeroizing;

use bw_ssh_agent_shared::ipc::endpoint_address;
use bw_ssh_agent_shared::ipc::protocol::{IpcRequest, IpcResponse};
use bw_ssh_agent_shared::transport::{
    LocalStream, read_bounded_line, serve_local_endpoint, wake_local_endpoint,
};

const MAX_IPC_LINE_BYTES: usize = 2 * 1024 * 1024;
const MAX_IPC_CONNECTIONS: usize = 32;

pub struct IpcServerHandle {
    stop_flag: Arc<AtomicBool>,
    endpoint: String,
}

impl IpcServerHandle {
    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        wake_local_endpoint(&self.endpoint);
    }
}

pub fn start_server<F>(shutdown: Arc<AtomicBool>, handler: Arc<F>) -> Result<IpcServerHandle, String>
where
    F: Fn(IpcRequest) -> IpcResponse + Send + Sync + 'static,
{
    let endpoint = endpoint_address()?;
    start_server_at(endpoint, shutdown, handler)
}

pub(crate) fn start_server_at<F>(
    endpoint: String,
    shutdown: Arc<AtomicBool>,
    handler: Arc<F>,
) -> Result<IpcServerHandle, String>
where
    F: Fn(IpcRequest) -> IpcResponse + Send + Sync + 'static,
{
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
    let ep_clone = endpoint.clone();
    let stop_clone = Arc::clone(&shutdown);

    thread::Builder::new()
        .name("ipc-server".to_string())
        .spawn(move || {
            let ready_tx_ok = ready_tx.clone();
            let ready_tx_err = ready_tx;
            serve_local_endpoint(
                &ep_clone,
                stop_clone,
                MAX_IPC_CONNECTIONS,
                move || {
                    let _ = ready_tx_ok.send(Ok(()));
                },
                move |err| {
                    let _ = ready_tx_err.send(Err(err));
                },
                Arc::new(move |stream, _peer| {
                    handle_connection(stream, &*handler);
                }),
            );
        })
        .map_err(|e| format!("Failed to spawn IPC server thread: {e}"))?;

    match ready_rx.recv() {
        Ok(Ok(())) => Ok(IpcServerHandle {
            stop_flag: shutdown,
            endpoint,
        }),
        Ok(Err(e)) => Err(format!("Failed to bind local IPC server: {e}")),
        Err(_) => Err("IPC server thread terminated unexpectedly".to_string()),
    }
}

fn write_json_line(stream: &mut LocalStream, response: &IpcResponse) {
    if let Ok(mut encoded) = serde_json::to_string(response) {
        encoded.push('\n');
        let _ = stream.write_all(encoded.as_bytes());
        let _ = stream.flush();
    }
}

fn handle_connection<F>(mut stream: LocalStream, handler: &F)
where
    F: Fn(IpcRequest) -> IpcResponse,
{
    #[cfg(not(target_os = "windows"))]
    {
        let timeout = Some(std::time::Duration::from_secs(5));
        let _ = stream.set_read_timeout(timeout);
        let _ = stream.set_write_timeout(timeout);
    }

    let mut line = Zeroizing::new(String::new());
    {
        let mut reader = BufReader::new(&mut stream);
        match read_bounded_line(&mut reader, &mut line, MAX_IPC_LINE_BYTES) {
            Ok(0) => return,
            Ok(_) if line.trim().is_empty() => return,
            Ok(_) => {}
            Err(e) => {
                let err_resp = IpcResponse::Error(format!("Invalid IPC payload: {e}"));
                write_json_line(&mut stream, &err_resp);
                return;
            }
        }
    }

    let response = match serde_json::from_str::<IpcRequest>(line.trim()) {
        Ok(req) => handler(req),
        Err(e) => IpcResponse::Error(format!("Invalid IPC payload: {e}")),
    };

    write_json_line(&mut stream, &response);
}

#[cfg(test)]
mod tests {
    use bw_ssh_agent_shared::config::AppConfig;
    use bw_ssh_agent_shared::ipc::client::send_to;
    use bw_ssh_agent_shared::transport::connect_local_endpoint;

    use crate::daemon::DaemonCore;

    use super::*;

    #[test]
    fn ipc_server_client_roundtrip_handles_ok_snapshot_and_invalid_payloads() {
        let id = uuid::Uuid::new_v4().to_string();
        #[cfg(target_os = "windows")]
        let endpoint = format!(r"\\.\pipe\bw-ssh-agent-ipc-test-{id}");
        #[cfg(not(target_os = "windows"))]
        let endpoint = bw_ssh_agent_shared::transport::private_runtime_dir()
            .unwrap()
            .join(format!("i-{}.sock", &id[..8]))
            .display()
            .to_string();

        let core = DaemonCore::new_for_test(AppConfig::default());
        let shutdown = Arc::new(AtomicBool::new(false));
        let ipc_core = Arc::clone(&core);
        let handle = start_server_at(
            endpoint.clone(),
            Arc::clone(&shutdown),
            Arc::new(move |req: IpcRequest| match req {
                IpcRequest::Ping => IpcResponse::Ok,
                IpcRequest::GetSnapshot => IpcResponse::Snapshot(Box::new(ipc_core.snapshot())),
                _ => IpcResponse::Error("unsupported".to_string()),
            }),
        )
        .unwrap();

        assert!(matches!(send_to(&endpoint, &IpcRequest::Ping), Ok(IpcResponse::Ok)));
        match send_to(&endpoint, &IpcRequest::GetSnapshot).unwrap() {
            IpcResponse::Snapshot(snap) => {
                assert!(snap.keys.is_empty());
            }
            other => panic!("unexpected response: {other:?}"),
        }

        {
            let mut raw = connect_local_endpoint(&endpoint).unwrap();
            raw.write_all(b"not-valid-json\n").unwrap();
            raw.flush().unwrap();
            let mut line = String::new();
            let mut reader = BufReader::new(raw);
            read_bounded_line(&mut reader, &mut line, MAX_IPC_LINE_BYTES).unwrap();
            let resp: IpcResponse = serde_json::from_str(line.trim()).unwrap();
            assert!(matches!(resp, IpcResponse::Error(_)));
        }

        {
            let mut raw = connect_local_endpoint(&endpoint).unwrap();
            let mut big = "a".repeat(MAX_IPC_LINE_BYTES + 16);
            big.push('\n');
            let _ = raw.write_all(big.as_bytes());
            let _ = raw.flush();
            let mut line = String::new();
            let mut reader = BufReader::new(raw);
            read_bounded_line(&mut reader, &mut line, MAX_IPC_LINE_BYTES).unwrap();
            let resp: IpcResponse = serde_json::from_str(line.trim()).unwrap();
            assert!(matches!(resp, IpcResponse::Error(_)));
        }

        assert!(matches!(send_to(&endpoint, &IpcRequest::Ping), Ok(IpcResponse::Ok)));
        handle.stop();
    }
}
