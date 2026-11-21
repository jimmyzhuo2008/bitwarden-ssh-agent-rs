pub mod client;
pub mod protocol;
pub mod server;

pub fn endpoint_address() -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        Ok(format!(
            r"\\.\pipe\bw-ssh-agent-ipc-{}",
            crate::transport::sanitized_user_tag()
        ))
    }

    #[cfg(not(target_os = "windows"))]
    {
        Ok(crate::transport::private_runtime_dir()?
            .join("ipc.sock")
            .display()
            .to_string())
    }
}
