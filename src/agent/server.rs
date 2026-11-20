use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::agent::protocol::{
    SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENT_SIGN_RESPONSE, SSH_AGENTC_REQUEST_IDENTITIES,
    SSH_AGENTC_SIGN_REQUEST, decode_sign_request, encode_identities_answer, encode_sign_response,
    extract_userauth_target, read_packet, write_failure, write_packet,
};
use crate::agent::{AgentServerStatus, format_agent_endpoint};
use crate::daemon::DaemonCore;

pub struct AgentServerHandle {
    stop_flag: Arc<AtomicBool>,
    endpoint: String,
}

impl AgentServerHandle {
    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        wake_agent_listener(&self.endpoint);
    }
}

/// Starts the real OpenSSH Agent server on a lightweight background thread.
/// Windows: Named Pipe (default `\\.\pipe\openssh-ssh-agent`).
/// macOS / Linux: Unix Domain Socket (mode 0600).
pub fn start_agent_server(
    core: Arc<DaemonCore>,
    configured_endpoint: &str,
    status_slot: Arc<Mutex<AgentServerStatus>>,
) -> AgentServerHandle {
    let endpoint = format_agent_endpoint(configured_endpoint);
    let stop_flag = Arc::new(AtomicBool::new(false));

    let thread_stop = Arc::clone(&stop_flag);
    let thread_ep = endpoint.clone();

    let _ = thread::Builder::new()
        .name("bw-ssh-agent-server".to_string())
        .spawn(move || {
            run_server_loop(core, &thread_ep, thread_stop, status_slot);
        });

    AgentServerHandle {
        stop_flag,
        endpoint,
    }
}

fn handle_agent_connection<S: Read + Write>(
    mut stream: S,
    core: &Arc<DaemonCore>,
    client_process: String,
    client_pid: u32,
) {
    while let Ok(Some((msg_type, payload))) = read_packet(&mut stream) {
        let write_res = match msg_type {
            SSH_AGENTC_REQUEST_IDENTITIES => {
                let ids = core.agent_identities();
                let body = encode_identities_answer(&ids);
                write_packet(&mut stream, SSH_AGENT_IDENTITIES_ANSWER, &body)
            }
            SSH_AGENTC_SIGN_REQUEST => match decode_sign_request(&payload) {
                Ok(sign_req) => {
                    let target_host = extract_userauth_target(&sign_req.data)
                        .unwrap_or_else(|| "SSH Session".to_string());
                    match core.agent_sign_request(
                        &sign_req.key_blob,
                        &sign_req.data,
                        sign_req.flags,
                        client_process.clone(),
                        client_pid,
                        target_host,
                    ) {
                        Ok(sig_blob) => {
                            let body = encode_sign_response(&sig_blob);
                            write_packet(&mut stream, SSH_AGENT_SIGN_RESPONSE, &body)
                        }
                        Err(_) => write_failure(&mut stream),
                    }
                }
                Err(_) => write_failure(&mut stream),
            },
            // Read-only agent: reject add/remove/lock mutations
            _ => write_failure(&mut stream),
        };

        if write_res.is_err() {
            break;
        }
    }
}

#[cfg(target_os = "windows")]
fn run_server_loop(
    core: Arc<DaemonCore>,
    endpoint: &str,
    stop_flag: Arc<AtomicBool>,
    status_slot: Arc<Mutex<AgentServerStatus>>,
) {
    use std::fs::File;
    use std::os::windows::io::FromRawHandle;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_PIPE_CONNECTED, GetLastError, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    let mut wide_name: Vec<u16> = endpoint.encode_utf16().collect();
    wide_name.push(0);

    let mut first_instance = true;

    while !stop_flag.load(Ordering::Relaxed) {
        let open_mode = if first_instance {
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            PIPE_ACCESS_DUPLEX
        };

        let handle = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                65_536,
                65_536,
                0,
                std::ptr::null(),
            )
        };

        if handle == INVALID_HANDLE_VALUE {
            let err_code = unsafe { GetLastError() };
            let msg = if first_instance && err_code == 5 {
                "Pipe already in use (Win32 error 5). Stop Windows 'ssh-agent' service or choose a custom pipe name in Settings.".to_string()
            } else {
                format!("CreateNamedPipeW failed (Win32 error {err_code})")
            };
            if let Ok(mut s) = status_slot.lock() {
                *s = AgentServerStatus::Error {
                    endpoint: endpoint.to_string(),
                    message: msg,
                };
            }
            break;
        }

        if first_instance {
            first_instance = false;
            if let Ok(mut s) = status_slot.lock() {
                *s = AgentServerStatus::Listening {
                    endpoint: endpoint.to_string(),
                };
            }
        }

        let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
        let ok = connected != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;

        if stop_flag.load(Ordering::Relaxed) {
            unsafe {
                CloseHandle(handle);
            }
            break;
        }

        if !ok {
            unsafe {
                CloseHandle(handle);
            }
            continue;
        }

        let (client_pid, client_process) = query_pipe_client_info(handle);
        let file = unsafe { File::from_raw_handle(handle.cast()) };
        let conn_core = Arc::clone(&core);

        thread::spawn(move || {
            handle_agent_connection(file, &conn_core, client_process, client_pid);
        });
    }
}

#[cfg(target_os = "windows")]
fn query_pipe_client_info(pipe_handle: windows_sys::Win32::Foundation::HANDLE) -> (u32, String) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    let mut pid: u32 = 0;
    let got_pid = unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut pid) } != 0;
    if !got_pid || pid == 0 {
        return (0, "ssh-client".to_string());
    }

    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc_handle.is_null() {
        return (pid, format!("pid-{pid}"));
    }

    let mut buf = vec![0u16; 512];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(proc_handle, 0, buf.as_mut_ptr(), &mut len) } != 0;
    unsafe {
        CloseHandle(proc_handle);
    }

    if ok && len > 0 {
        let full = String::from_utf16_lossy(&buf[..len as usize]);
        let name = std::path::Path::new(&full)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("ssh-client")
            .to_string();
        (pid, name)
    } else {
        (pid, format!("pid-{pid}"))
    }
}

#[cfg(target_os = "windows")]
fn wake_agent_listener(endpoint: &str) {
    let _ = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(endpoint);
}

#[cfg(not(target_os = "windows"))]
fn run_server_loop(
    core: Arc<DaemonCore>,
    endpoint: &str,
    stop_flag: Arc<AtomicBool>,
    status_slot: Arc<Mutex<AgentServerStatus>>,
) {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let path = std::path::PathBuf::from(endpoint);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::remove_file(&path);

    let listener = match UnixListener::bind(&path) {
        Ok(l) => l,
        Err(e) => {
            if let Ok(mut s) = status_slot.lock() {
                *s = AgentServerStatus::Error {
                    endpoint: endpoint.to_string(),
                    message: format!("Failed to bind Unix socket: {e}"),
                };
            }
            return;
        }
    };

    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    if let Ok(mut s) = status_slot.lock() {
        *s = AgentServerStatus::Listening {
            endpoint: endpoint.to_string(),
        };
    }

    for conn in listener.incoming() {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        let Ok(stream) = conn else {
            continue;
        };
        let conn_core = Arc::clone(&core);
        thread::spawn(move || {
            handle_agent_connection(stream, &conn_core, "ssh-client".to_string(), 0);
        });
    }

    let _ = std::fs::remove_file(&path);
}

#[cfg(not(target_os = "windows"))]
fn wake_agent_listener(endpoint: &str) {
    let _ = std::os::unix::net::UnixStream::connect(endpoint);
}
