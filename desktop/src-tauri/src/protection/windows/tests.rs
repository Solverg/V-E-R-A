//! Exercise real cross-process events against a private, off-screen window.
//! No user's windows are targeted and the helper times out independently.
use super::*;
use std::{fs, process::Command, thread};

fn wait_until(mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut msg = MSG::default();
    while !predicate() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for test window"
        );
        unsafe {
            while PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
#[ignore = "child process for window_round_trip"]
fn test_window_child() {
    let Ok(dir) = std::env::var("VERA_TEST_WINDOW_DIR") else {
        return;
    };
    let dir = std::path::Path::new(&dir);
    wait_until(|| dir.join("ready").exists());
    unsafe {
        let hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW,
            windows_sys::w!("STATIC"),
            windows_sys::w!("VERA window test"),
            WS_POPUP,
            -31000,
            -31000,
            32,
            32,
            null_mut(),
            null_mut(),
            null_mut(),
            null(),
        );
        assert!(!hwnd.is_null());
        ShowWindow(hwnd, SW_SHOWNA);
        wait_until(|| dir.join("done").exists());
        DestroyWindow(hwnd);
    }
}

#[test]
fn window_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("test-window.exe");
    fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    let path = exe.to_str().unwrap();
    let guard = Guard::open(dir.path().join("protection.json")).unwrap();
    let password = "test-window-01";
    guard.action("setup", "", password, path, 0).unwrap();
    let mut child = Command::new(&exe)
        .env("VERA_TEST_WINDOW_DIR", dir.path())
        .args([
            "--ignored",
            "--exact",
            "protection::windows::tests::test_window_child",
        ])
        .spawn()
        .unwrap();
    unsafe {
        let hook = SetWinEventHook(
            EVENT_OBJECT_SHOW,
            EVENT_OBJECT_SHOW,
            null_mut(),
            Some(on_event),
            child.id(),
            0,
            WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
        );
        assert!(!hook.is_null());
        fs::write(dir.path().join("ready"), b"").unwrap();
        let mut window = null_mut();
        wait_until(|| {
            for handle in EVENTS.take() {
                let hwnd = handle as HWND;
                if hide(&mut guard.session.lock().unwrap(), hwnd).is_some() {
                    window = hwnd;
                    return true;
                }
            }
            false
        });
        UnhookWinEvent(hook);
        wait_until(|| IsWindowVisible(window) == 0);
        assert_eq!(guard.status().unwrap()["apps"][0]["hidden"], 1);
        assert!(guard.action("quit", "bad", "", "", 0).is_err());
        assert!(guard.action("unlock", "bad", "", path, 5).is_err());
        assert_eq!(IsWindowVisible(window), 0);
        guard.action("unlock", password, "", path, 5).unwrap();
        wait_until(|| IsWindowVisible(window) != 0);
        assert!(hide(&mut guard.session.lock().unwrap(), window).is_none());
        for action in ["disable", "quit"] {
            guard.action("lock", "", "", path, 0).unwrap();
            assert!(hide(&mut guard.session.lock().unwrap(), window).is_some());
            wait_until(|| IsWindowVisible(window) == 0);
            guard.action(action, password, "", "", 0).unwrap();
            wait_until(|| IsWindowVisible(window) != 0);
            if action == "disable" {
                guard.action("enable", password, "", "", 0).unwrap();
            }
        }
    }
    fs::write(dir.path().join("done"), b"").unwrap();
    assert!(child.wait().unwrap().success());
}
