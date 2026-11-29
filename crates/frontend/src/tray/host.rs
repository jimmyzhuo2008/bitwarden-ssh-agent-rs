use std::process::{Child, Command};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use bw_ssh_agent_shared::ports::{DaemonUiPort, TrayViewState};

use crate::tray::event_loop::{TrayCommand, TrayNotifier};

pub struct DesktopUiHost {
    notifier: TrayNotifier,
    children: Mutex<UiChildren>,
}

#[derive(Default)]
struct UiChildren {
    main_ui_child: Option<Child>,
    approve_ui_child: Option<Child>,
}

impl DesktopUiHost {
    pub fn new(notifier: TrayNotifier) -> Self {
        Self {
            notifier,
            children: Mutex::new(UiChildren::default()),
        }
    }
}

impl DaemonUiPort for DesktopUiHost {
    fn on_state_changed(&self, state: TrayViewState) {
        self.notifier.send(TrayCommand::Refresh(state));
    }

    fn open_or_focus_main_window(&self) {
        let mut guard = self.children.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(child) = guard.main_ui_child.as_mut() {
            match child.try_wait() {
                Ok(None) => {
                    #[cfg(target_os = "windows")]
                    focus_window_by_title("Bitwarden SSH Agent", child.id());
                    return;
                }
                _ => {
                    guard.main_ui_child = None;
                }
            }
        }

        if let Ok(child) = spawn_self_ui(&["--ui", "main"]) {
            guard.main_ui_child = Some(child);
        }
    }

    fn spawn_approve_popup(&self, request_id: &str) {
        if let Ok(child) = spawn_self_ui(&["--ui", "approve", "--request-id", request_id]) {
            let mut guard = self.children.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mut prev) = guard.approve_ui_child.take() {
                let _ = prev.try_wait();
            }
            guard.approve_ui_child = Some(child);
        }
    }

    fn close_all_windows(&self) {
        let (mut main_child, mut approve_child) = {
            let mut guard = self.children.lock().unwrap_or_else(|e| e.into_inner());
            (guard.main_ui_child.take(), guard.approve_ui_child.take())
        };

        #[cfg(target_os = "windows")]
        {
            if let Some(child) = main_child.as_ref() {
                close_window_by_title("Bitwarden SSH Agent", child.id());
            }
            if let Some(child) = approve_child.as_ref() {
                close_window_by_title("Bitwarden SSH Agent — Approval", child.id());
            }
        }

        if main_child.is_some() || approve_child.is_some() {
            thread::sleep(Duration::from_millis(120));
        }

        for child_opt in [&mut main_child, &mut approve_child] {
            if let Some(child) = child_opt
                && matches!(child.try_wait(), Ok(None))
            {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    fn request_exit(&self) {
        self.notifier.send(TrayCommand::Quit);
    }
}

fn spawn_self_ui(args: &[&str]) -> Result<Child, String> {
    let exe = std::env::current_exe().map_err(|e| format!("Failed to resolve current exe: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.args(args);

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    cmd.spawn()
        .map_err(|e| format!("Failed to spawn UI subprocess: {e}"))
}

#[cfg(target_os = "windows")]
fn find_child_window_by_title(
    title: &str,
    expected_pid: u32,
) -> Option<windows_sys::Win32::Foundation::HWND> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, GetWindowThreadProcessId};
    let mut wide: Vec<u16> = title.encode_utf16().collect();
    wide.push(0);
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), wide.as_ptr());
        if hwnd.is_null() {
            return None;
        }
        let mut window_pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut window_pid);
        if window_pid == expected_pid {
            Some(hwnd)
        } else {
            None
        }
    }
}

#[cfg(target_os = "windows")]
fn focus_window_by_title(title: &str, expected_pid: u32) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_RESTORE, SetForegroundWindow, ShowWindow};
    if let Some(hwnd) = find_child_window_by_title(title, expected_pid) {
        unsafe {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }
}

#[cfg(target_os = "windows")]
fn close_window_by_title(title: &str, expected_pid: u32) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CLOSE};
    if let Some(hwnd) = find_child_window_by_title(title, expected_pid) {
        unsafe {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
    }
}
