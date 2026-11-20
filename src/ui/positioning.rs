use egui::{Pos2, Vec2};

const MARGIN_X: f32 = 16.0;
const MARGIN_Y: f32 = 16.0;

/// Computes the initial bottom-right outer position (in logical egui points)
/// respecting the OS taskbar/work area when available before window creation.
pub fn initial_bottom_right_position(window_size: Vec2) -> Option<Pos2> {
    #[cfg(target_os = "windows")]
    {
        compute_windows_bottom_right(window_size)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = window_size;
        None
    }
}

/// Fallback runtime positioning using egui's viewport monitor info for macOS / Linux
/// (or if pre-launch OS work area detection wasn't available).
pub fn fallback_bottom_right_position(ctx: &egui::Context, window_size: Vec2) -> Option<Pos2> {
    let monitor_size = ctx.input(|i| i.viewport().monitor_size)?;
    let taskbar_safe_bottom = 56.0;
    let x = (monitor_size.x - window_size.x - MARGIN_X).max(8.0);
    let y = (monitor_size.y - window_size.y - taskbar_safe_bottom).max(8.0);
    Some(Pos2::new(x, y))
}

#[cfg(target_os = "windows")]
fn compute_windows_bottom_right(window_size: Vec2) -> Option<Pos2> {
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::UI::HiDpi::{
        DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForSystem,
        SetProcessDpiAwarenessContext,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{SPI_GETWORKAREA, SystemParametersInfoW};

    unsafe {
        // Ensure we read physical pixels matching winit's per-monitor DPI awareness
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

        let mut work_area: RECT = std::mem::zeroed();
        let ok = SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            (&mut work_area as *mut RECT).cast(),
            0,
        );
        if ok == 0 {
            return None;
        }

        let dpi = GetDpiForSystem();
        let scale = if dpi > 0 { dpi as f32 / 96.0 } else { 1.0 };

        let work_right_pt = work_area.right as f32 / scale;
        let work_bottom_pt = work_area.bottom as f32 / scale;

        let x = (work_right_pt - window_size.x - MARGIN_X).max(8.0);
        let y = (work_bottom_pt - window_size.y - MARGIN_Y).max(8.0);
        Some(Pos2::new(x, y))
    }
}
