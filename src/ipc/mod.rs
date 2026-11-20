pub mod client;
pub mod protocol;
pub mod server;

use interprocess::local_socket::Name;

#[cfg(target_os = "windows")]
use interprocess::local_socket::{GenericNamespaced, ToNsName};

#[cfg(not(target_os = "windows"))]
use interprocess::local_socket::{GenericFilePath, ToFsName};

fn sanitized_user_tag() -> String {
    let raw = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "default".to_string());
    raw.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

#[cfg(not(target_os = "windows"))]
pub fn unix_socket_path() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("bw-ssh-agent-ipc-{}.sock", sanitized_user_tag()))
}

pub fn endpoint_name() -> Result<Name<'static>, String> {
    #[cfg(target_os = "windows")]
    {
        let name = format!("bw-ssh-agent-ipc-{}", sanitized_user_tag());
        name.to_ns_name::<GenericNamespaced>()
            .map_err(|e| format!("Invalid IPC pipe name: {e}"))
    }

    #[cfg(not(target_os = "windows"))]
    {
        let path = unix_socket_path();
        path.to_fs_name::<GenericFilePath>()
            .map_err(|e| format!("Invalid IPC socket path: {e}"))
    }
}
