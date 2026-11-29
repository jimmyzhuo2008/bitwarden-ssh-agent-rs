use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use bw_ssh_agent_shared::routing::{PeerTargetContext, normalize_ip};
use bw_ssh_agent_shared::transport::sanitize_display_text;

pub fn detect_peer_target(client_pid: u32, client_process: &str) -> PeerTargetContext {
    if client_pid == 0 {
        return PeerTargetContext::default();
    }

    let endpoints = query_pid_tcp_endpoints(client_pid);
    let distinct_ips: HashSet<IpAddr> = endpoints.iter().map(|ep| normalize_ip(ep.ip())).collect();
    let ambiguous_multi_ip = distinct_ips.len() > 1;

    let (cli_host, cli_port) = query_pid_command_line(client_pid)
        .map(|args| parse_ssh_cli_target(&args, client_process))
        .unwrap_or((None, None));
    let cli_host = cli_host
        .map(|h| sanitize_display_text(&h, 256))
        .filter(|h| !h.is_empty());

    PeerTargetContext {
        remote_endpoints: endpoints,
        cli_host,
        cli_port,
        ambiguous_multi_ip,
    }
}

pub fn parse_ssh_cli_target(args: &[String], client_process: &str) -> (Option<String>, Option<u16>) {
    if args.is_empty() {
        return (None, None);
    }

    let tool = tool_kind(&args[0]).or_else(|| tool_kind(client_process));
    let Some(tool) = tool else {
        return (None, None);
    };

    let opts_with_arg: &[char] = match tool {
        SshToolKind::Ssh => &[
            'B', 'b', 'c', 'D', 'E', 'e', 'F', 'I', 'i', 'J', 'L', 'l', 'm', 'O', 'o', 'P', 'p',
            'Q', 'R', 'S', 'W', 'w',
        ],
        SshToolKind::Scp => &['c', 'D', 'F', 'i', 'J', 'l', 'o', 'P', 'S', 'X'],
        SshToolKind::Sftp => &['B', 'b', 'c', 'D', 'F', 'i', 'J', 'l', 'o', 'P', 'R', 'S', 's'],
    };
    let port_opt = match tool {
        SshToolKind::Ssh => 'p',
        SshToolKind::Scp | SshToolKind::Sftp => 'P',
    };

    let mut cli_port: Option<u16> = None;
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 1usize;
    let mut after_double_dash = false;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            idx += 1;
            continue;
        }

        if !after_double_dash && arg.starts_with('-') && arg.len() > 1 {
            let mut chars = arg[1..].chars().peekable();
            while let Some(ch) = chars.next() {
                if opts_with_arg.contains(&ch) {
                    let inline_val: String = chars.collect();
                    let val = if !inline_val.is_empty() {
                        Some(inline_val)
                    } else if idx + 1 < args.len() {
                        idx += 1;
                        Some(args[idx].clone())
                    } else {
                        None
                    };
                    if ch == port_opt
                        && let Some(v) = val
                        && let Ok(p) = v.trim().parse::<u16>()
                    {
                        cli_port = Some(p);
                    }
                    break;
                }
            }
            idx += 1;
            continue;
        }

        positionals.push(arg);
        idx += 1;
    }

    match tool {
        SshToolKind::Ssh => {
            let Some(dest) = positionals.first().copied() else {
                return (None, cli_port);
            };
            let (host, uri_port) = parse_destination_spec(dest, false);
            (host, cli_port.or(uri_port))
        }
        SshToolKind::Sftp => {
            let Some(dest) = positionals.first().copied() else {
                return (None, cli_port);
            };
            let (host, uri_port) = parse_destination_spec(dest, true);
            (host, cli_port.or(uri_port))
        }
        SshToolKind::Scp => {
            for pos in positionals {
                if is_scp_remote_spec(pos) {
                    let (host, uri_port) = parse_destination_spec(pos, true);
                    if host.is_some() {
                        return (host, cli_port.or(uri_port));
                    }
                }
            }
            (None, cli_port)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SshToolKind {
    Ssh,
    Scp,
    Sftp,
}

fn tool_kind(bin: &str) -> Option<SshToolKind> {
    let file_name = Path::new(bin)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(bin)
        .to_ascii_lowercase();
    let stem = file_name.strip_suffix(".exe").unwrap_or(&file_name);
    match stem {
        "ssh" => Some(SshToolKind::Ssh),
        "scp" => Some(SshToolKind::Scp),
        "sftp" => Some(SshToolKind::Sftp),
        _ => None,
    }
}

fn is_scp_remote_spec(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    if lower.starts_with("scp://") || lower.starts_with("sftp://") {
        return true;
    }
    let bytes = arg.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    if arg.starts_with('/') || arg.starts_with("./") || arg.starts_with("../") || arg.starts_with(".\\")
    {
        return false;
    }
    arg.contains(':')
}

fn parse_destination_spec(raw: &str, strip_remote_path: bool) -> (Option<String>, Option<u16>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, None);
    }

    for scheme in ["ssh://", "scp://", "sftp://"] {
        if let Some(rest) = trimmed
            .get(..scheme.len())
            .filter(|p| p.eq_ignore_ascii_case(scheme))
            .map(|_| &trimmed[scheme.len()..])
        {
            let authority = rest.split('/').next().unwrap_or(rest);
            let host_port = authority
                .rsplit_once('@')
                .map(|(_, rhs)| rhs)
                .unwrap_or(authority);
            return split_uri_host_port(host_port);
        }
    }

    let without_user = trimmed
        .rsplit_once('@')
        .map(|(_, rhs)| rhs)
        .unwrap_or(trimmed);

    if let Some(after_open) = without_user.strip_prefix('[')
        && let Some((inside, _after_close)) = after_open.split_once(']')
    {
        let clean = inside.trim();
        return if clean.is_empty() {
            (None, None)
        } else {
            (Some(clean.to_string()), None)
        };
    }

    if strip_remote_path
        && let Some((host, _path)) = without_user.split_once(':')
    {
        let clean = host.trim();
        return if clean.is_empty() {
            (None, None)
        } else {
            (Some(clean.to_string()), None)
        };
    }

    let clean = without_user.trim();
    if clean.is_empty() {
        (None, None)
    } else {
        (Some(clean.to_string()), None)
    }
}

fn split_uri_host_port(host_port: &str) -> (Option<String>, Option<u16>) {
    let hp = host_port.trim();
    if hp.is_empty() {
        return (None, None);
    }

    if let Some(after_open) = hp.strip_prefix('[')
        && let Some((inside, rest)) = after_open.split_once(']')
    {
        let port = rest
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok());
        let clean = inside.trim();
        return if clean.is_empty() {
            (None, port)
        } else {
            (Some(clean.to_string()), port)
        };
    }

    if let Some((host, port_str)) = hp.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        let clean = host.trim();
        return if clean.is_empty() {
            (None, Some(port))
        } else {
            (Some(clean.to_string()), Some(port))
        };
    }

    (Some(hp.to_string()), None)
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn split_windows_cmdline(cmdline: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    let mut chars = cmdline.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            '\\' => {
                let mut slashes = 1usize;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    slashes += 1;
                }
                if chars.peek() == Some(&'"') {
                    for _ in 0..(slashes / 2) {
                        current.push('\\');
                    }
                    if slashes % 2 == 1 {
                        chars.next();
                        current.push('"');
                        has_token = true;
                    }
                } else {
                    for _ in 0..slashes {
                        current.push('\\');
                    }
                    has_token = true;
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    args.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            c => {
                current.push(c);
                has_token = true;
            }
        }
    }

    if has_token {
        args.push(current);
    }
    args
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
fn dedup_endpoints(endpoints: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut deduped = Vec::with_capacity(endpoints.len());
    let mut seen = HashSet::new();
    for ep in endpoints {
        if seen.insert(ep) {
            deduped.push(ep);
        }
    }
    deduped
}

#[cfg(target_os = "windows")]
fn query_pid_tcp_endpoints(pid: u32) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    collect_windows_tcp_v4(pid, &mut out);
    collect_windows_tcp_v6(pid, &mut out);
    dedup_endpoints(out)
}

#[cfg(target_os = "windows")]
fn query_windows_tcp_table(af: u32) -> Option<Vec<u32>> {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, TCP_TABLE_OWNER_PID_CONNECTIONS,
    };

    let mut buf_bytes: u32 = 0;
    let first = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut buf_bytes,
            0,
            af,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER && first != NO_ERROR {
        return None;
    }

    let mut buf: Vec<u32> = Vec::new();
    for _ in 0..3 {
        let needed_bytes = (buf_bytes as usize).saturating_add(1024);
        buf.resize(needed_bytes.div_ceil(4), 0);
        buf_bytes = (buf.len() * 4) as u32;
        let res = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut buf_bytes,
                0,
                af,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if res == NO_ERROR {
            return if buf.len() * 4 >= std::mem::size_of::<u32>() {
                Some(buf)
            } else {
                None
            };
        }
        if res != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
    }

    None
}

#[cfg(target_os = "windows")]
fn collect_windows_tcp_v4(pid: u32, out: &mut Vec<SocketAddr>) {
    use std::net::Ipv4Addr;

    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_SENT, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let Some(buf) = query_windows_tcp_table(AF_INET as u32) else {
        return;
    };
    let total_bytes = buf.len() * 4;
    let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
    let num_entries = unsafe { std::ptr::addr_of!((*table_ptr).dwNumEntries).read() } as usize;
    let header_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let count = num_entries.min(total_bytes.saturating_sub(header_offset) / row_size);

    let rows_ptr = unsafe { std::ptr::addr_of!((*table_ptr).table).cast::<MIB_TCPROW_OWNER_PID>() };
    for i in 0..count {
        let row = unsafe { rows_ptr.add(i).read_unaligned() };
        if row.dwOwningPid != pid {
            continue;
        }
        if row.dwState != MIB_TCP_STATE_ESTAB as u32 && row.dwState != MIB_TCP_STATE_SYN_SENT as u32 {
            continue;
        }
        let ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
        let port = u16::from_be(row.dwRemotePort as u16);
        if !ip.is_unspecified() && port != 0 {
            out.push(SocketAddr::new(IpAddr::V4(ip), port));
        }
    }
}

#[cfg(target_os = "windows")]
fn collect_windows_tcp_v6(pid: u32, out: &mut Vec<SocketAddr>) {
    use std::net::Ipv6Addr;

    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_SENT, MIB_TCP6ROW_OWNER_PID,
        MIB_TCP6TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;

    let Some(buf) = query_windows_tcp_table(AF_INET6 as u32) else {
        return;
    };
    let total_bytes = buf.len() * 4;
    let table_ptr = buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
    let num_entries = unsafe { std::ptr::addr_of!((*table_ptr).dwNumEntries).read() } as usize;
    let header_offset = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
    let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
    let count = num_entries.min(total_bytes.saturating_sub(header_offset) / row_size);

    let rows_ptr = unsafe { std::ptr::addr_of!((*table_ptr).table).cast::<MIB_TCP6ROW_OWNER_PID>() };
    for i in 0..count {
        let row = unsafe { rows_ptr.add(i).read_unaligned() };
        if row.dwOwningPid != pid {
            continue;
        }
        if row.dwState != MIB_TCP_STATE_ESTAB as u32 && row.dwState != MIB_TCP_STATE_SYN_SENT as u32 {
            continue;
        }
        let ip = normalize_ip(IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)));
        let port = u16::from_be(row.dwRemotePort as u16);
        if !ip.is_unspecified() && port != 0 {
            out.push(SocketAddr::new(ip, port));
        }
    }
}

#[cfg(target_os = "windows")]
fn query_pid_command_line(pid: u32) -> Option<Vec<String>> {
    use core::ffi::c_void;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationProcess(
            process_handle: HANDLE,
            process_information_class: u32,
            process_information: *mut c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC0000004u32 as i32;
    const STATUS_BUFFER_TOO_SMALL: i32 = 0xC0000023u32 as i32;
    const STATUS_BUFFER_OVERFLOW: i32 = 0x80000005u32 as i32;
    const MAX_CMDLINE_BYTES: u32 = 1024 * 1024;

    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc_handle.is_null() {
        return None;
    }

    let mut buf: Vec<usize> = vec![0; 512];
    let mut ret_len: u32 = 0;
    let mut ok = false;

    for _ in 0..3 {
        let byte_len = (buf.len() * std::mem::size_of::<usize>()) as u32;
        let status = unsafe {
            NtQueryInformationProcess(
                proc_handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr().cast(),
                byte_len,
                &mut ret_len,
            )
        };
        if status >= 0 {
            ok = true;
            break;
        }
        if (status == STATUS_INFO_LENGTH_MISMATCH
            || status == STATUS_BUFFER_TOO_SMALL
            || status == STATUS_BUFFER_OVERFLOW)
            && ret_len > 0
            && ret_len <= MAX_CMDLINE_BYTES
        {
            let words = (ret_len as usize)
                .saturating_add(64)
                .div_ceil(std::mem::size_of::<usize>());
            buf.resize(words, 0);
        } else {
            break;
        }
    }

    unsafe {
        CloseHandle(proc_handle);
    }

    if !ok || buf.len() * std::mem::size_of::<usize>() < std::mem::size_of::<UnicodeString>() {
        return None;
    }

    let us = unsafe { &*(buf.as_ptr().cast::<UnicodeString>()) };
    if us.buffer.is_null() || us.length == 0 || us.length % 2 != 0 {
        return None;
    }

    let buf_start = buf.as_ptr() as usize;
    let buf_end = buf_start + buf.len() * std::mem::size_of::<usize>();
    let str_start = us.buffer as usize;
    let str_end = str_start.checked_add(us.length as usize)?;
    if str_start < buf_start || str_end > buf_end {
        return None;
    }

    let slice = unsafe { std::slice::from_raw_parts(us.buffer, (us.length / 2) as usize) };
    let raw_cmdline = String::from_utf16_lossy(slice);
    let args = split_windows_cmdline(&raw_cmdline);
    if args.is_empty() { None } else { Some(args) }
}

#[cfg(target_os = "linux")]
fn query_pid_tcp_endpoints(pid: u32) -> Vec<SocketAddr> {
    let mut inodes = HashSet::new();
    let fd_dir = format!("/proc/{pid}/fd");
    if let Ok(entries) = std::fs::read_dir(&fd_dir) {
        for entry in entries.flatten() {
            if let Ok(target) = std::fs::read_link(entry.path())
                && let Some(s) = target.to_str()
                && let Some(rest) = s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']'))
                && let Ok(inode) = rest.parse::<u64>()
            {
                inodes.insert(inode);
            }
        }
    }
    if inodes.is_empty() {
        return Vec::new();
    }

    let mut endpoints = Vec::new();
    if let Ok(content) = std::fs::read_to_string("/proc/net/tcp") {
        parse_proc_net_tcp(&content, false, &inodes, &mut endpoints);
    }
    if let Ok(content) = std::fs::read_to_string("/proc/net/tcp6") {
        parse_proc_net_tcp(&content, true, &inodes, &mut endpoints);
    }

    dedup_endpoints(endpoints)
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_net_tcp(
    content: &str,
    ipv6: bool,
    inodes: &HashSet<u64>,
    out: &mut Vec<SocketAddr>,
) {
    use std::net::{Ipv4Addr, Ipv6Addr};

    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        if cols[3] != "01" && cols[3] != "02" {
            continue;
        }
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if !inodes.contains(&inode) {
            continue;
        }
        let Some((ip_hex, port_hex)) = cols[2].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let ip = if !ipv6 {
            let Ok(raw) = u32::from_str_radix(ip_hex, 16) else {
                continue;
            };
            IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))
        } else {
            if ip_hex.len() != 32 {
                continue;
            }
            let mut bytes = [0u8; 16];
            let mut valid = true;
            for chunk in 0..4 {
                let start = chunk * 8;
                let Ok(word) = u32::from_str_radix(&ip_hex[start..start + 8], 16) else {
                    valid = false;
                    break;
                };
                bytes[chunk * 4..chunk * 4 + 4].copy_from_slice(&word.to_ne_bytes());
            }
            if !valid {
                continue;
            }
            normalize_ip(IpAddr::V6(Ipv6Addr::from(bytes)))
        };
        if !ip.is_unspecified() {
            out.push(SocketAddr::new(ip, port));
        }
    }
}

#[cfg(target_os = "linux")]
fn query_pid_command_line(pid: u32) -> Option<Vec<String>> {
    let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let args: Vec<String> = bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).to_string())
        .collect();
    if args.is_empty() { None } else { Some(args) }
}

#[cfg(all(not(target_os = "windows"), not(target_os = "linux")))]
fn query_pid_tcp_endpoints(_pid: u32) -> Vec<SocketAddr> {
    Vec::new()
}

#[cfg(all(not(target_os = "windows"), not(target_os = "linux")))]
fn query_pid_command_line(_pid: u32) -> Option<Vec<String>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_various_openssh_command_lines() {
        let args = split_windows_cmdline(
            r#""C:\Windows\System32\OpenSSH\ssh.exe" -p 2222 -o BatchMode=yes root@45.76.12.34"#,
        );
        assert_eq!(
            parse_ssh_cli_target(&args, "ssh.exe"),
            (Some("45.76.12.34".to_string()), Some(2222))
        );

        let jump_outer = split_windows_cmdline("ssh -J bastion-host -p2200 ubuntu@10.0.1.5");
        assert_eq!(
            parse_ssh_cli_target(&jump_outer, "ssh.exe"),
            (Some("10.0.1.5".to_string()), Some(2200))
        );

        let jump_inner = split_windows_cmdline("ssh -W 10.0.1.5:22 bastion-host");
        assert_eq!(
            parse_ssh_cli_target(&jump_inner, "ssh.exe"),
            (Some("bastion-host".to_string()), None)
        );

        let git_ssh = split_windows_cmdline(
            r#"ssh -o SendEnv=GIT_PROTOCOL git@github.com "git-upload-pack 'owner/repo.git'""#,
        );
        assert_eq!(
            parse_ssh_cli_target(&git_ssh, "ssh.exe"),
            (Some("github.com".to_string()), None)
        );

        let uri_ssh = split_windows_cmdline("ssh ssh://root@[2001:db8::1]:2222");
        assert_eq!(
            parse_ssh_cli_target(&uri_ssh, "ssh.exe"),
            (Some("2001:db8::1".to_string()), Some(2222))
        );

        let scp_cmd = split_windows_cmdline(r#"scp -P 2202 C:\tmp\a.txt root@45.76.12.34:/tmp/"#);
        assert_eq!(
            parse_ssh_cli_target(&scp_cmd, "scp.exe"),
            (Some("45.76.12.34".to_string()), Some(2202))
        );

        let ssh_add = split_windows_cmdline("ssh-add -L");
        assert_eq!(parse_ssh_cli_target(&ssh_add, "ssh-add.exe"), (None, None));
    }

    #[test]
    fn parse_ssh_cli_target_handles_double_dash_bundled_flags_sftp_and_edge_cases() {
        assert_eq!(parse_ssh_cli_target(&[], "ssh"), (None, None));
        assert_eq!(detect_peer_target(0, "ssh"), PeerTargetContext::default());

        let double_dash = split_windows_cmdline("ssh -4p2222 -- root@example.org");
        assert_eq!(
            parse_ssh_cli_target(&double_dash, "ssh"),
            (Some("example.org".to_string()), Some(2222))
        );

        let sftp_cmd = split_windows_cmdline("sftp -P 2200 sftp://deploy@files.example.com/data");
        assert_eq!(
            parse_ssh_cli_target(&sftp_cmd, "sftp"),
            (Some("files.example.com".to_string()), Some(2200))
        );

        let scp_v6 = split_windows_cmdline("scp ./local.txt user@[2001:db8::1]:/tmp/");
        assert_eq!(
            parse_ssh_cli_target(&scp_v6, "scp"),
            (Some("2001:db8::1".to_string()), None)
        );
    }

    #[test]
    fn split_windows_cmdline_handles_quotes_and_backslashes() {
        let parsed = split_windows_cmdline("ssh\t\"my\\\"arg\"\tC:\\\\dir\\\\");
        assert_eq!(parsed, vec!["ssh", "my\"arg", "C:\\\\dir\\\\"]);
        assert!(split_windows_cmdline("   \t  ").is_empty());
    }

    #[test]
    fn parse_proc_net_tcp_parses_v4_v6_and_filters_states_and_inodes() {
        let mut inodes = HashSet::new();
        inodes.insert(1001);
        inodes.insert(1002);

        let v4_ip = u32::from_ne_bytes([45, 76, 12, 34]);
        let v4_sample = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
               0: 0100007F:9999 {v4_ip:08X}:08AE 01 00000000:00000000 00:00000000 00000000 1000 0 1001 1 00000000 20 4 30 10 -1\n\
               1: 0100007F:9998 {v4_ip:08X}:0016 0A 00000000:00000000 00:00000000 00000000 1000 0 1001 1 00000000 20 4 30 10 -1\n\
               2: 0100007F:9997 {v4_ip:08X}:0016 01 00000000:00000000 00:00000000 00000000 1000 0 9999 1 00000000 20 4 30 10 -1\n"
        );
        let mut out_v4 = Vec::new();
        parse_proc_net_tcp(&v4_sample, false, &inodes, &mut out_v4);
        assert_eq!(out_v4, vec!["45.76.12.34:2222".parse().unwrap()]);

        let w0 = u32::from_ne_bytes([0, 0, 0, 0]);
        let w1 = u32::from_ne_bytes([0, 0, 0, 0]);
        let w2 = u32::from_ne_bytes([0, 0, 0xff, 0xff]);
        let w3 = u32::from_ne_bytes([10, 0, 1, 5]);
        let v6_sample = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
               0: 00000000000000000000000000000000:1111 {w0:08X}{w1:08X}{w2:08X}{w3:08X}:0016 02 0:0 0:0 0 1000 0 1002\n"
        );
        let mut out_v6 = Vec::new();
        parse_proc_net_tcp(&v6_sample, true, &inodes, &mut out_v6);
        assert_eq!(out_v6, vec!["10.0.1.5:22".parse().unwrap()]);
    }

    #[cfg(any(target_os = "windows", target_os = "linux"))]
    #[test]
    fn detects_live_tcp_endpoint_for_current_process() {
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = listener.local_addr().unwrap();
        let _client = TcpStream::connect(server_addr).unwrap();
        let _accepted = listener.accept().unwrap();

        let endpoints = query_pid_tcp_endpoints(std::process::id());
        assert!(
            endpoints.contains(&server_addr),
            "expected {server_addr} in {endpoints:?}"
        );
    }

    #[cfg(any(target_os = "windows", target_os = "linux"))]
    #[test]
    fn reads_current_process_command_line() {
        let args = query_pid_command_line(std::process::id());
        assert!(args.is_some());
        assert!(!args.unwrap().is_empty());
    }
}
