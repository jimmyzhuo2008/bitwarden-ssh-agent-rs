use std::sync::{Arc, Condvar, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::daemon::DaemonCore;

pub struct SyncSignal {
    state: Mutex<SyncSignalState>,
    cvar: Condvar,
}

struct SyncSignalState {
    manual_trigger: bool,
    config_changed: bool,
}

impl SyncSignal {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(SyncSignalState {
                manual_trigger: false,
                config_changed: false,
            }),
            cvar: Condvar::new(),
        }
    }

    pub fn trigger_now(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.manual_trigger = true;
            self.cvar.notify_one();
        }
    }

    pub fn notify_config_changed(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.config_changed = true;
            self.cvar.notify_one();
        }
    }

    pub fn wake_for_shutdown(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.config_changed = true;
            self.cvar.notify_all();
        }
    }
}

impl Default for SyncSignal {
    fn default() -> Self {
        Self::new()
    }
}

/// Ultra-lightweight background sync scheduler using only `std::thread` + `Condvar`.
/// Consumes 0% CPU while sleeping between sync intervals.
pub fn spawn_sync_scheduler(
    core: Arc<DaemonCore>,
    signal: Arc<SyncSignal>,
    shutdown: Arc<AtomicBool>,
) {
    let _ = thread::Builder::new()
        .name("bw-sync-scheduler".to_string())
        .spawn(move || {
            let mut last_attempt = Instant::now();

            while !shutdown.load(Ordering::Relaxed) {
                let interval_secs = core.sync_interval_secs();

                let should_sync = {
                    let mut guard = match signal.state.lock() {
                        Ok(g) => g,
                        Err(_) => break,
                    };

                    if guard.manual_trigger {
                        guard.manual_trigger = false;
                        true
                    } else if interval_secs == 0 {
                        // Manual-only mode: sleep until explicitly signaled
                        let res = signal.cvar.wait(guard);
                        match res {
                            Ok(mut g) => {
                                let manual = g.manual_trigger;
                                g.manual_trigger = false;
                                g.config_changed = false;
                                manual
                            }
                            Err(_) => break,
                        }
                    } else {
                        let elapsed = last_attempt.elapsed();
                        let target = Duration::from_secs(interval_secs);
                        if elapsed >= target {
                            true
                        } else {
                            let remaining = target - elapsed;
                            match signal.cvar.wait_timeout(guard, remaining) {
                                Ok((mut g, timeout_res)) => {
                                    let manual = g.manual_trigger;
                                    g.manual_trigger = false;
                                    g.config_changed = false;
                                    manual || timeout_res.timed_out()
                                }
                                Err(_) => break,
                            }
                        }
                    }
                };

                if shutdown.load(Ordering::Relaxed) {
                    break;
                }

                if should_sync {
                    last_attempt = Instant::now();
                    if core.is_unlocked() {
                        let _ = core.perform_sync();
                    }
                }
            }
        });
}
