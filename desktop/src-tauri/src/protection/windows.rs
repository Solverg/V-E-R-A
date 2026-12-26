//! All WinEvent callbacks run on the registering thread. Queue handles only:
//! calls into other windows or Tauri can pump messages and re-enter a callback.
use super::{key, Guard, Session};
#[cfg(test)]
mod tests;
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    ptr::{null, null_mut},
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME, HWND, LPARAM},
    System::Threading::{
        GetCurrentThreadId, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
        PROCESS_QUERY_LIMITED_INFORMATION,
    },
    UI::{
        Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK},
        WindowsAndMessaging::*,
    },
};

#[derive(PartialEq)]
struct Owner {
    pid: u32,
    created: u64,
    id: String,
}

fn owner(hwnd: HWND) -> Option<Owner> {
    // SAFETY: all pointers refer to live stack variables or the path buffer.
    // The only handle we own is released before returning.
    unsafe {
        let mut pid = 0;
        if GetWindowThreadProcessId(hwnd, &mut pid) == 0 || pid == std::process::id() {
            return None;
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let mut path = [0u16; 32768];
        let mut len = path.len() as u32;
        let mut birth = FILETIME::default();
        let ok = QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut len) != 0
            && GetProcessTimes(
                process,
                &mut birth,
                &mut FILETIME::default(),
                &mut FILETIME::default(),
                &mut FILETIME::default(),
            ) != 0;
        CloseHandle(process);
        if !ok {
            return None;
        }
        Some(Owner {
            pid,
            created: ((birth.dwHighDateTime as u64) << 32) | birth.dwLowDateTime as u64,
            id: key(&String::from_utf16_lossy(&path[..len as usize])),
        })
    }
}

struct Hidden {
    owner: Owner,
    show: SHOW_WINDOW_CMD,
    requested: Option<Instant>,
}

#[derive(Default)]
pub(super) struct Tracker {
    hidden: HashMap<isize, Hidden>,
    pub(super) failed: HashSet<String>,
}

impl Tracker {
    pub(super) fn count(&self, id: &str) -> usize {
        self.hidden.values().filter(|h| h.owner.id == id).count()
    }

    pub(super) fn restore(&mut self, release: impl Fn(&str) -> bool) {
        self.failed.retain(|id| !release(id));
        self.hidden.retain(|&handle, held| {
            let hwnd = handle as HWND;
            // A dead window's handle and PID can both be reused.
            if owner(hwnd).as_ref() != Some(&held.owner) {
                return false;
            }
            if !release(&held.owner.id) {
                if unsafe { IsWindowVisible(hwnd) } == 0 {
                    held.requested = None;
                }
                return true;
            }
            unsafe {
                ShowWindowAsync(hwnd, held.show);
            }
            false
        });
    }
}

fn hide(s: &mut Session, hwnd: HWND) -> Option<String> {
    // Filter child controls, menus, and non-interactive tooltip windows.
    unsafe {
        if hwnd.is_null()
            || GetAncestor(hwnd, GA_ROOT) != hwnd
            || IsWindowVisible(hwnd) == 0
            || GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 & WS_EX_NOACTIVATE != 0
        {
            return None;
        }
        let target = owner(hwnd)?;
        if !s.locked(&target.id) {
            return None;
        }
        let show = if IsIconic(hwnd) != 0 {
            SW_SHOWMINNOACTIVE
        } else if IsZoomed(hwnd) != 0 {
            SW_SHOWMAXIMIZED
        } else {
            SW_SHOWNA
        };
        let mut pid = 0;
        if GetWindowThreadProcessId(hwnd, &mut pid) == 0 || pid != target.pid {
            return None;
        }
        if ShowWindowAsync(hwnd, SW_HIDE) == 0 {
            s.windows.failed.insert(target.id);
            return None;
        }
        let id = target.id.clone();
        let requested = s
            .windows
            .hidden
            .get(&(hwnd as isize))
            .filter(|h| h.owner == target)
            .and_then(|h| h.requested)
            .unwrap_or_else(Instant::now);
        if requested.elapsed() >= Duration::from_secs(1) {
            // An accepted asynchronous request need not be acted on.
            s.windows.failed.insert(id.clone());
        }
        s.windows.hidden.insert(
            hwnd as isize,
            Hidden {
                owner: target,
                show,
                requested: Some(requested),
            },
        );
        Some(id)
    }
}

thread_local! {
    static EVENTS: RefCell<Vec<isize>> = const { RefCell::new(Vec::new()) };
}
static THREAD: AtomicU32 = AtomicU32::new(0);

pub(super) fn rescan() {
    let thread = THREAD.load(Ordering::Acquire);
    if thread != 0 {
        unsafe {
            PostThreadMessageW(thread, WM_APP, 0, 0);
        }
    }
}

unsafe extern "system" fn on_event(
    _: HWINEVENTHOOK,
    _: u32,
    hwnd: HWND,
    object: i32,
    child: i32,
    _: u32,
    _: u32,
) {
    if object == OBJID_WINDOW && child == 0 && !hwnd.is_null() {
        EVENTS.with(|events| events.borrow_mut().push(hwnd as isize));
    }
}

unsafe extern "system" fn collect(hwnd: HWND, data: LPARAM) -> i32 {
    // EnumWindows calls synchronously and data is our live Vec.
    unsafe {
        (&mut *(data as *mut Vec<isize>)).push(hwnd as isize);
    }
    1
}

fn check_windows(app: &AppHandle, mut handles: Vec<isize>, scan: bool) {
    let guard = app.state::<Guard>();
    let Ok(mut s) = guard.session.lock() else {
        return;
    };
    if s.quitting || !s.config.enabled || s.config.apps.is_empty() {
        return;
    }
    let mut changed = s.expire(Instant::now());
    let failed = s.windows.failed.clone();
    if scan || changed {
        s.windows.failed.clear();
        let count = s.windows.hidden.len();
        s.windows.restore(|_| false);
        changed |= count != s.windows.hidden.len();
        unsafe {
            EnumWindows(Some(collect), &mut handles as *mut Vec<isize> as LPARAM);
        }
    }
    handles.sort_unstable();
    handles.dedup();
    let mut prompts = Vec::new();
    for handle in handles {
        let known = s.windows.hidden.contains_key(&handle);
        if let Some(id) = hide(&mut s, handle as HWND) {
            changed |= !known;
            if !known || !scan {
                if let Some(path) = s.config.apps.iter().find(|p| key(p) == id) {
                    if !prompts.contains(path) {
                        prompts.push(path.clone());
                    }
                }
            }
        }
    }
    changed |= s.windows.failed != failed;
    let warning = s.windows.failed.difference(&failed).next().is_some();
    drop(s);
    if warning {
        let _ = app.emit("protection-warning", ());
    }
    if changed {
        let _ = app.emit("protection-changed", ());
    }
    if !prompts.is_empty() {
        crate::show_main_window(app);
        for path in prompts {
            let _ = app.emit("protection-prompt", path);
        }
    }
}

fn subscribe() -> Vec<HWINEVENTHOOK> {
    [
        EVENT_OBJECT_SHOW,
        EVENT_SYSTEM_FOREGROUND,
        EVENT_SYSTEM_MINIMIZEEND,
    ]
    .into_iter()
    .map(|event| unsafe {
        SetWinEventHook(
            event,
            event,
            null_mut(),
            Some(on_event),
            0,
            0,
            WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
        )
    })
    .filter(|hook| !hook.is_null())
    .collect()
}

pub(super) fn start(app: AppHandle) -> Result<(), String> {
    let (ready, started) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("vera-windows".into())
        .spawn(move || unsafe {
            let mut msg = MSG::default();
            PeekMessageW(&mut msg, null_mut(), 0, 0, PM_NOREMOVE);
            let mut hooks = Vec::new();
            THREAD.store(GetCurrentThreadId(), Ordering::Release);
            if ready.send(()).is_err() {
                return;
            }
            let mut next_scan = Instant::now();
            loop {
                let mut scan = Instant::now() >= next_scan;
                while PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {
                    if msg.message == WM_APP {
                        scan = true;
                    }
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                let events = EVENTS.take();
                if scan {
                    let enabled = app.state::<Guard>().session.lock().is_ok_and(|s| {
                        s.config.enabled && !s.config.apps.is_empty() && !s.quitting
                    });
                    if !enabled {
                        for hook in hooks.drain(..) {
                            UnhookWinEvent(hook);
                        }
                        // No window subscription or polling until a rule changes.
                        WaitMessage();
                        next_scan = Instant::now();
                        continue;
                    }
                    if hooks.is_empty() {
                        hooks = subscribe();
                    }
                    // Also cover pre-existing windows and missed events. Scan
                    // more frequently if a WinEvent subscription is unavailable.
                    next_scan = Instant::now()
                        + Duration::from_millis(if hooks.len() == 3 { 1000 } else { 250 });
                }
                if scan || !events.is_empty() {
                    check_windows(&app, events, scan);
                }
                let timeout = next_scan
                    .saturating_duration_since(Instant::now())
                    .as_millis() as u32;
                MsgWaitForMultipleObjects(0, null(), 0, timeout.max(1), QS_ALLINPUT);
            }
        })
        .map_err(|_| super::ERROR)?;
    started
        .recv()
        .map_err(|_| "Не удалось подключить события окон Windows.".into())
}
