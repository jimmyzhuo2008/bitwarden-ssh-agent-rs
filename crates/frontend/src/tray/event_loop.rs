use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;
#[cfg(target_os = "windows")]
use std::sync::Mutex;

use bw_ssh_agent_shared::ports::{DaemonControlPort, TrayViewState};
use tray_icon::menu::MenuEvent;
use tray_icon::{MouseButton, MouseButtonState, TrayIconEvent};

use crate::tray::{
    MENU_LOCK_VAULT, MENU_OPEN_MAIN, MENU_QUIT, MENU_SYNC_NOW, MENU_TOGGLE_PAUSE,
    build_tray_icon, update_tray_icon,
};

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

fn dispatch_tray_and_menu_events(control: &Arc<dyn DaemonControlPort>) -> bool {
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
                control.open_or_focus_main_window();
            }
            _ => {}
        }
    }

    while let Ok(event) = MenuEvent::receiver().try_recv() {
        match event.id.as_ref() {
            MENU_OPEN_MAIN => control.open_or_focus_main_window(),
            MENU_SYNC_NOW => control.request_async_sync(),
            MENU_TOGGLE_PAUSE => control.toggle_paused(),
            MENU_LOCK_VAULT => control.lock_vault(),
            MENU_QUIT => {
                should_quit = true;
            }
            _ => {}
        }
    }

    should_quit
}

#[cfg(target_os = "windows")]
pub fn run_headless_tray_loop(
    control: Arc<dyn DaemonControlPort>,
    notifier: &TrayNotifier,
    rx: Receiver<TrayCommand>,
) -> Result<(), String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, GetMessageW, MSG, TranslateMessage,
    };

    notifier.bind_current_thread();

    let initial_state = control.tray_view_state();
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

        if dispatch_tray_and_menu_events(&control) {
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
    control: Arc<dyn DaemonControlPort>,
    _notifier: &TrayNotifier,
    rx: Receiver<TrayCommand>,
) -> Result<(), String> {
    use std::time::Duration;

    let initial_state = control.tray_view_state();
    let tray = build_tray_icon(&initial_state)?;

    loop {
        if dispatch_tray_and_menu_events(&control) {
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
