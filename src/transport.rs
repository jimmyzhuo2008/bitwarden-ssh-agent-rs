use std::io::{self, BufRead, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

#[cfg(target_os = "windows")]
pub type LocalStream = std::fs::File;

#[cfg(not(target_os = "windows"))]
pub type LocalStream = std::os::unix::net::UnixStream;

pub struct PeerInfo {
    pub pid: u32,
    pub process_name: String,
}

pub struct ConnectionLimiter {
    active: Arc<AtomicUsize>,
    max: usize,
}

pub struct ConnectionGuard {
    active: Arc<AtomicUsize>,
}

impl ConnectionLimiter {
    pub fn new(max: usize) -> Self {
        Self {
            active: Arc::new(AtomicUsize::new(0)),
            max: max.max(1),
        }
    }

    pub fn try_acquire(&self) -> Option<ConnectionGuard> {
        self.active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if cur < self.max { Some(cur + 1) } else { None }
            })
            .ok()
            .map(|_| ConnectionGuard {
                active: Arc::clone(&self.active),
            })
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut String,
    max_bytes: usize,
) -> io::Result<usize> {
    buf.clear();
    let n = reader.by_ref().take((max_bytes + 1) as u64).read_line(buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Line exceeded maximum allowed length",
        ));
    }
    Ok(n)
}

pub fn sanitize_display_text(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
                )
        })
        .collect();
    cleaned.trim().chars().take(max_chars).collect()
}

pub fn sanitized_user_tag() -> String {
    let raw = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "default".to_string());
    let tag: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if tag.is_empty() {
        "default".to_string()
    } else {
        tag
    }
}

#[cfg(not(target_os = "windows"))]
pub fn private_runtime_dir() -> Result<std::path::PathBuf, String> {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.trim().is_empty()
    {
        return ensure_private_dir(&std::path::PathBuf::from(xdg).join("bw-ssh-agent"));
    }
    let uid = unsafe { libc::geteuid() };
    ensure_private_dir(&std::env::temp_dir().join(format!("bw-ssh-agent-{uid}")))
}

#[cfg(not(target_os = "windows"))]
fn ensure_private_dir(dir: &std::path::Path) -> Result<std::path::PathBuf, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if let Err(e) = std::fs::create_dir_all(dir) {
        return Err(format!("Failed to create runtime directory: {e}"));
    }
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("Failed to inspect runtime directory: {e}"))?;
    if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
        return Err("Runtime directory is not a regular directory".to_string());
    }
    let uid = unsafe { libc::geteuid() };
    if meta.uid() != uid {
        return Err("Runtime directory is not owned by current user".to_string());
    }
    if (meta.mode() & 0o077) != 0 {
        return Err("Runtime directory permissions are too permissive".to_string());
    }
    Ok(dir.to_path_buf())
}

#[cfg(not(target_os = "windows"))]
pub fn remove_stale_socket(path: &std::path::Path) -> Result<(), String> {
    use std::os::unix::fs::FileTypeExt;

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_socket() {
                std::fs::remove_file(path)
                    .map_err(|e| format!("Failed to remove stale socket: {e}"))
            } else {
                Err("Refusing to remove non-socket file".to_string())
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Failed to inspect socket path: {e}")),
    }
}

#[cfg(target_os = "windows")]
struct OwnerOnlySecurity {
    _acl_buf: Vec<u32>,
    sd: Box<windows_sys::Win32::Security::SECURITY_DESCRIPTOR>,
}

#[cfg(target_os = "windows")]
impl OwnerOnlySecurity {
    fn for_current_user() -> Result<Self, String> {
        use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_ALL, HANDLE};
        use windows_sys::Win32::Security::{
            ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, GetLengthSid,
            GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor, SECURITY_DESCRIPTOR,
            SetSecurityDescriptorDacl, TOKEN_QUERY, TOKEN_USER, TokenUser,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let mut token: HANDLE = std::ptr::null_mut();
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if opened == 0 || token.is_null() {
            return Err("OpenProcessToken failed".to_string());
        }

        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            unsafe {
                CloseHandle(token);
            }
            return Err("GetTokenInformation size query failed".to_string());
        }

        let mut token_buf: Vec<u64> = vec![0; (needed as usize).div_ceil(8)];
        let got = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                token_buf.as_mut_ptr().cast(),
                (token_buf.len() * 8) as u32,
                &mut needed,
            )
        };
        unsafe {
            CloseHandle(token);
        }
        if got == 0 {
            return Err("GetTokenInformation failed".to_string());
        }

        let user_sid = unsafe { (*token_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        if user_sid.is_null() {
            return Err("Current user SID is null".to_string());
        }

        let sid_len = unsafe { GetLengthSid(user_sid) } as usize;
        if sid_len == 0 {
            return Err("GetLengthSid returned 0".to_string());
        }

        let acl_bytes = (std::mem::size_of::<ACL>()
            + std::mem::size_of::<ACCESS_ALLOWED_ACE>()
            + sid_len)
            .saturating_sub(std::mem::size_of::<u32>());
        let mut acl_buf = vec![0u32; acl_bytes.div_ceil(4)];
        let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();

        if unsafe { InitializeAcl(acl_ptr, (acl_buf.len() * 4) as u32, ACL_REVISION) } == 0 {
            return Err("InitializeAcl failed".to_string());
        }
        if unsafe { AddAccessAllowedAce(acl_ptr, ACL_REVISION, GENERIC_ALL, user_sid) } == 0 {
            return Err("AddAccessAllowedAce failed".to_string());
        }

        let mut sd = Box::new(unsafe { std::mem::zeroed::<SECURITY_DESCRIPTOR>() });
        let sd_ptr = (&mut *sd as *mut SECURITY_DESCRIPTOR).cast();
        if unsafe { InitializeSecurityDescriptor(sd_ptr, 1) } == 0 {
            return Err("InitializeSecurityDescriptor failed".to_string());
        }
        if unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl_ptr.cast(), 0) } == 0 {
            return Err("SetSecurityDescriptorDacl failed".to_string());
        }

        Ok(Self {
            _acl_buf: acl_buf,
            sd,
        })
    }

    fn security_attributes(&mut self) -> windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
        use windows_sys::Win32::Security::{SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR};
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: (&mut *self.sd as *mut SECURITY_DESCRIPTOR).cast(),
            bInheritHandle: 0,
        }
    }
}

#[cfg(target_os = "windows")]
pub fn serve_local_endpoint<F, S>(
    endpoint: &str,
    stop_flag: Arc<AtomicBool>,
    max_connections: usize,
    on_listening: S,
    on_error: impl Fn(String),
    handler: Arc<F>,
) where
    F: Fn(LocalStream, PeerInfo) + Send + Sync + 'static,
    S: FnOnce(),
{
    use std::fs::File;
    use std::os::windows::io::FromRawHandle;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_PIPE_CONNECTED, GetLastError, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    let mut sec = match OwnerOnlySecurity::for_current_user() {
        Ok(s) => s,
        Err(e) => {
            on_error(format!("Failed to build pipe security descriptor: {e}"));
            return;
        }
    };

    let mut wide_name: Vec<u16> = endpoint.encode_utf16().collect();
    wide_name.push(0);

    let limiter = ConnectionLimiter::new(max_connections);
    let mut first_instance = true;
    let mut on_listening = Some(on_listening);

    while !stop_flag.load(Ordering::Relaxed) {
        let open_mode = if first_instance {
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            PIPE_ACCESS_DUPLEX
        };
        let sa = sec.security_attributes();

        let handle = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                65_536,
                65_536,
                0,
                &sa,
            )
        };

        if handle == INVALID_HANDLE_VALUE {
            let err_code = unsafe { GetLastError() };
            let msg = if first_instance && err_code == 5 {
                "Pipe already in use (Win32 error 5). Stop Windows 'ssh-agent' service or choose a custom pipe name in Settings.".to_string()
            } else {
                format!("CreateNamedPipeW failed (Win32 error {err_code})")
            };
            on_error(msg);
            break;
        }

        if first_instance {
            first_instance = false;
            if let Some(cb) = on_listening.take() {
                cb();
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

        let Some(permit) = limiter.try_acquire() else {
            unsafe {
                CloseHandle(handle);
            }
            continue;
        };

        let peer = query_pipe_peer_info(handle);
        let file = unsafe { File::from_raw_handle(handle.cast()) };
        let conn_handler = Arc::clone(&handler);

        thread::spawn(move || {
            let _guard = permit;
            conn_handler(file, peer);
        });
    }
}

#[cfg(target_os = "windows")]
fn query_pipe_peer_info(pipe_handle: windows_sys::Win32::Foundation::HANDLE) -> PeerInfo {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    let mut pid: u32 = 0;
    let got_pid = unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut pid) } != 0;
    if !got_pid || pid == 0 {
        return PeerInfo {
            pid: 0,
            process_name: "ssh-client".to_string(),
        };
    }

    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc_handle.is_null() {
        return PeerInfo {
            pid,
            process_name: format!("pid-{pid}"),
        };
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
            .map(|s| sanitize_display_text(s, 128))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ssh-client".to_string());
        PeerInfo {
            pid,
            process_name: name,
        }
    } else {
        PeerInfo {
            pid,
            process_name: format!("pid-{pid}"),
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn serve_local_endpoint<F, S>(
    endpoint: &str,
    stop_flag: Arc<AtomicBool>,
    max_connections: usize,
    on_listening: S,
    on_error: impl Fn(String),
    handler: Arc<F>,
) where
    F: Fn(LocalStream, PeerInfo) + Send + Sync + 'static,
    S: FnOnce(),
{
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let path = std::path::PathBuf::from(endpoint);
    if let Some(parent) = path.parent()
        && let Err(e) = ensure_private_dir(parent)
    {
        on_error(e);
        return;
    }
    if let Err(e) = remove_stale_socket(&path) {
        on_error(e);
        return;
    }

    let listener = match UnixListener::bind(&path) {
        Ok(l) => l,
        Err(e) => {
            on_error(format!("Failed to bind Unix socket: {e}"));
            return;
        }
    };

    if let Err(e) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)) {
        let _ = remove_stale_socket(&path);
        on_error(format!("Failed to set Unix socket permissions: {e}"));
        return;
    }

    on_listening();
    let limiter = ConnectionLimiter::new(max_connections);

    for conn in listener.incoming() {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        let Ok(stream) = conn else {
            continue;
        };
        let Some(peer) = verify_and_query_unix_peer(&stream) else {
            continue;
        };
        let Some(permit) = limiter.try_acquire() else {
            continue;
        };
        let conn_handler = Arc::clone(&handler);
        thread::spawn(move || {
            let _guard = permit;
            conn_handler(stream, peer);
        });
    }

    let _ = remove_stale_socket(&path);
}

#[cfg(not(target_os = "windows"))]
fn verify_and_query_unix_peer(stream: &std::os::unix::net::UnixStream) -> Option<PeerInfo> {
    use std::os::unix::io::AsRawFd;

    let my_uid = unsafe { libc::geteuid() };

    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 || cred.uid != my_uid {
            return None;
        }
        let pid = cred.pid.max(0) as u32;
        let process_name = if pid > 0 {
            std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .ok()
                .map(|s| sanitize_display_text(&s, 128))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("pid-{pid}"))
        } else {
            "ssh-client".to_string()
        };
        return Some(PeerInfo { pid, process_name });
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
        if rc != 0 || euid != my_uid {
            return None;
        }

        #[cfg(target_os = "macos")]
        {
            let mut pid: libc::pid_t = 0;
            let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
            let pid_rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_LOCAL,
                    libc::LOCAL_PEERPID,
                    (&mut pid as *mut libc::pid_t).cast(),
                    &mut len,
                )
            };
            if pid_rc == 0 && pid > 0 {
                let pid_u32 = pid as u32;
                return Some(PeerInfo {
                    pid: pid_u32,
                    process_name: format!("pid-{pid_u32}"),
                });
            }
        }

        Some(PeerInfo {
            pid: 0,
            process_name: "ssh-client".to_string(),
        })
    }
}

#[cfg(target_os = "windows")]
pub fn connect_local_endpoint(endpoint: &str) -> Result<LocalStream, String> {
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

    let mut wide: Vec<u16> = endpoint.encode_utf16().collect();
    wide.push(0);

    for attempt in 0..4 {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(endpoint)
        {
            Ok(file) => return Ok(file),
            Err(e) if e.raw_os_error() == Some(231) && attempt < 3 => {
                unsafe {
                    WaitNamedPipeW(wide.as_ptr(), 2000);
                }
            }
            Err(e) => return Err(format!("Failed to connect to local endpoint: {e}")),
        }
    }

    Err("Failed to connect to local endpoint: pipe busy".to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn connect_local_endpoint(endpoint: &str) -> Result<LocalStream, String> {
    std::os::unix::net::UnixStream::connect(endpoint)
        .map_err(|e| format!("Failed to connect to local endpoint: {e}"))
}

pub fn wake_local_endpoint(endpoint: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(endpoint);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = std::os::unix::net::UnixStream::connect(endpoint);
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufReader, Cursor, Write};

    use super::*;

    #[test]
    fn bounded_line_rejects_oversized_input() {
        let mut reader = BufReader::new(Cursor::new(b"abcdef\n".to_vec()));
        let mut buf = String::new();
        let err = read_bounded_line(&mut reader, &mut buf, 4).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let mut reader_ok = BufReader::new(Cursor::new(b"abcd\n".to_vec()));
        let n = read_bounded_line(&mut reader_ok, &mut buf, 5).unwrap();
        assert_eq!(n, 5);
        assert_eq!(buf, "abcd\n");
    }

    #[test]
    fn sanitize_display_text_strips_controls_and_bidi() {
        let dirty = "  evil\u{202E}txt\n\x07\u{200F}name  ";
        assert_eq!(sanitize_display_text(dirty, 32), "eviltxtname");
        assert_eq!(sanitize_display_text("abcdef", 4), "abcd");
    }

    #[test]
    fn connection_limiter_enforces_cap_and_releases() {
        let limiter = ConnectionLimiter::new(2);
        let g1 = limiter.try_acquire().unwrap();
        let g2 = limiter.try_acquire().unwrap();
        assert!(limiter.try_acquire().is_none());
        drop(g1);
        let g3 = limiter.try_acquire();
        assert!(g3.is_some());
        drop((g2, g3));
    }

    #[test]
    fn local_endpoint_roundtrip_echo() {
        let id = uuid::Uuid::new_v4().to_string();
        #[cfg(target_os = "windows")]
        let endpoint = format!(r"\\.\pipe\bw-ssh-agent-test-{id}");
        #[cfg(not(target_os = "windows"))]
        let endpoint = private_runtime_dir()
            .unwrap()
            .join(format!("test-{id}.sock"))
            .display()
            .to_string();

        let stop = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
        let stop_clone = Arc::clone(&stop);
        let ep_clone = endpoint.clone();

        let join = thread::spawn(move || {
            serve_local_endpoint(
                &ep_clone,
                stop_clone,
                8,
                move || {
                    let _ = ready_tx.send(Ok(()));
                },
                move |err| {
                    eprintln!("transport test error: {err}");
                },
                Arc::new(|mut stream: LocalStream, peer: PeerInfo| {
                    assert!(peer.pid > 0 || !peer.process_name.is_empty());
                    let mut line = String::new();
                    let mut reader = BufReader::new(&mut stream);
                    if read_bounded_line(&mut reader, &mut line, 1024).is_ok() {
                        let _ = stream.write_all(line.as_bytes());
                        let _ = stream.flush();
                    }
                }),
            );
        });

        ready_rx.recv().unwrap().unwrap();
        let mut client = connect_local_endpoint(&endpoint).unwrap();
        client.write_all(b"ping\n").unwrap();
        client.flush().unwrap();
        let mut resp = String::new();
        let mut reader = BufReader::new(&mut client);
        read_bounded_line(&mut reader, &mut resp, 1024).unwrap();
        assert_eq!(resp, "ping\n");

        stop.store(true, Ordering::Relaxed);
        wake_local_endpoint(&endpoint);
        join.join().unwrap();
    }
}
