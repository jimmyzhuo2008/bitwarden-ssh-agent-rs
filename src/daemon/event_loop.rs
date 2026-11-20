use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};

use tray_icon::menu::MenuEvent;
use tray_icon::{MouseButton, MouseButtonState, TrayIconEvent};

use crate::daemon::tray::{
    MENU_LOCK_VAULT, MENU_OPEN_MAIN, MENU_QUIT, MENU_SYNC_NOW, MENU_TOGGLE_PAUSE, TrayViewState,
    build_tray_icon, update_tray_icon,
};
use crate::daemon::DaemonCore;

#[derive(Debug, Clone)]
pub enum TrayCommand {
    Refresh(TrayViewState),
    Quit,
}

#[derive(Clone)]
pub struct TrayNotifier {
    tx: Sender<TrayCommand>,
    #[cfg(target_os = "windows")]
    win_thread_id: Arc<Mutex<u32>>,
}

impl TrayNotifier {
    pub fn new(tx: Sender<TrayCommand>) -> Self {
        Self {
            tx,
            #[cfg(target_os = "windows")]
            win_thread_id: Arc::new(Mutex::new(0)),
        }
    }

    #[cfg(target_os = "windows")]
    pub fn bind_current_thread(&self) {
        let tid = unsafe { windows_sys::Win32::System::Threading::GetCurrentThreadId() };
        if let Ok(mut guard) = self.win_thread_id.lock() {
            *guard = tid;
        }
    }

    pub fn send(&self, cmd: TrayCommand) {
        let _ = self.tx.send(cmd);
        #[cfg(target_os = "windows")]
        {
            if let Ok(tid) = self.win_thread_id.lock()
                && *tid != 0
            {
                unsafe {
                    windows_sys::Win32::UI::WindowsAndMessaging::PostThreadMessageW(
                        *tid,
                        WM_APP_TRAY_WAKE,
                        0,
                        0,
                    );
                }
            }
        }
    }
}

#[cfg(target_os = "windows")]
const WM_APP_TRAY_WAKE: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 7;

fn dispatch_tray_and_menu_events(core: &Arc<DaemonCore>) -> bool {
    let mut should_quit = false;

    while let Ok(event) = TrayIconEvent::receiver().try_recv() {
        match event {
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
            | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } => {
                core.open_or_focus_main_window();
            }
            _ => {}
        }
    }

    while let Ok(event) = MenuEvent::receiver().try_recv() {
        match event.id.as_ref() {
            MENU_OPEN_MAIN => core.open_or_focus_main_window(),
            MENU_SYNC_NOW => core.request_async_sync(),
            MENU_TOGGLE_PAUSE => core.toggle_paused(),
            MENU_LOCK_VAULT => core.lock_vault(),
            MENU_QUIT => {
                should_quit = true;
            }
            _ => {}
        }
    }

    should_quit
}

/// Runs the platform-native headless tray event loop on the main thread.
/// Does not initialize any GUI toolkit (egui/wgpu/OpenGL).
#[cfg(target_os = "windows")]
pub fn run_headless_tray_loop(
    core: Arc<DaemonCore>,
    notifier: &TrayNotifier,
    rx: Receiver<TrayCommand>,
) -> Result<(), String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, GetMessageW, MSG, TranslateMessage,
    };

    notifier.bind_current_thread();

    let initial_state = core.tray_view_state();
    let tray = build_tray_icon(&initial_state)?;

    let mut msg: MSG = unsafe { std::mem::zeroed() };
    loop {
        let status = unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) };
        if status <= 0 {
            break;
        }

        if msg.message != WM_APP_TRAY_WAKE {
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        if dispatch_tray_and_menu_events(&core) {
            break;
        }

        let mut quit = false;
        while let Ok(cmd) = rx.try_recv() {
            match cmd {
                TrayCommand::Refresh(state) => update_tray_icon(&tray, &state),
                TrayCommand::Quit => {
                    quit = true;
                    break;
                }
            }
        }
        if quit {
            break;
        }
    }

    drop(tray);
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn run_headless_tray_loop(
    core: Arc<DaemonCore>,
    _notifier: &TrayNotifier,
    rx: Receiver<TrayCommand>,
) -> Result<(), String> {
    use std::time::Duration;

    let initial_state = core.tray_view_state();
    let tray = build_tray_icon(&initial_state)?;

    loop {
        if dispatch_tray_and_menu_events(&core) {
            break;
        }

        match rx.recv_timeout(Duration::from_millis(80)) {
            Ok(TrayCommand::Refresh(state)) => update_tray_icon(&tray, &state),
            Ok(TrayCommand::Quit) => break,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    drop(tray);
    Ok(())
}
