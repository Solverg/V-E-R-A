use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{atomic::{AtomicBool, AtomicU64, Ordering}, Mutex},
    thread,
    time::Duration,
};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_notification::NotificationExt;

mod protection;
use protection::Guard;

#[cfg(windows)]
mod glass;

// A synchronous command runs on the WebView thread that owns the compositor.
#[tauri::command]
fn sync_panel_blur(window: tauri::WebviewWindow, panels: Vec<[u32; 5]>) -> bool {
    #[cfg(windows)]
    {
        window.label() == "main" && window.hwnd().is_ok_and(|hwnd| glass::sync(hwnd, &panels))
    }
    #[cfg(not(windows))]
    {
        let _ = (window, panels);
        false
    }
}

const SIDECAR_DIRECTORY: &str = "binaries/vera-backend-x86_64-pc-windows-msvc";
const SIDECAR_EXECUTABLE: &str = "vera-backend-x86_64-pc-windows-msvc.exe";
const AUTOSTART_ARGUMENT: &str = "--autostart";
const SCAN_INTERVALS: [u64; 5] = [30, 60, 180, 300, 600];
const DEFAULT_SCAN_INTERVAL_SECONDS: u64 = 30;

fn is_autostart_launch() -> bool {
    std::env::args_os().any(|argument| argument == AUTOSTART_ARGUMENT)
}

fn sidecar_path(app: &AppHandle) -> Result<PathBuf, String> {
    let packaged_path = app
        .path()
        .resource_dir()
        .map_err(|error| format!("Не удалось найти ресурсы приложения: {error}"))?
        .join(SIDECAR_DIRECTORY)
        .join(SIDECAR_EXECUTABLE);

    if packaged_path.is_file() {
        return Ok(packaged_path);
    }

    // `tauri build` also produces an unbundled executable used during local
    // verification.  In that case resources still live in src-tauri.
    let development_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(SIDECAR_DIRECTORY)
        .join(SIDECAR_EXECUTABLE);
    if development_path.is_file() {
        return Ok(development_path);
    }

    Err(format!(
        "Не найден sidecar backend: {}",
        packaged_path.display()
    ))
}

#[derive(Default)]
struct MonitorState {
    enabled: AtomicBool,
    interval: AtomicU64,
    launch_due: AtomicBool,
    show_notifications: AtomicBool,
    exit_on_close: AtomicBool,
}

impl MonitorState {
    fn apply_settings(&self, config: &serde_json::Value) -> Result<(), String> {
        self.configure(
            config["monitoring_enabled"].as_bool().ok_or("Нет состояния мониторинга")?,
            config["scan_interval_sec"].as_u64().ok_or("Нет интервала проверки")?,
        )?;
        if let Some(enabled) = config["show_notifications"].as_bool() {
            self.show_notifications.store(enabled, Ordering::Release);
        }
        // Tray behavior is global and absent from a preset's monitoring fields.
        if let Some(minimize) = config["minimize_to_tray"].as_bool() {
            self.exit_on_close.store(!minimize, Ordering::Release);
        }
        Ok(())
    }

    fn notification(&self, terminated: u64) -> Option<String> {
        (terminated > 0 && self.show_notifications.load(Ordering::Acquire))
            .then(|| format!("Автоматически завершено процессов: {terminated}."))
    }

    fn configure(&self, enabled: bool, seconds: u64) -> Result<(), String> {
        if !SCAN_INTERVALS.contains(&seconds) {
            return Err("Выберите один из доступных интервалов проверки: 30 сек., 1, 3, 5 или 10 мин.".into());
        }
        self.interval.store(seconds, Ordering::Release);
        if !self.enabled.swap(enabled, Ordering::AcqRel) && enabled {
            self.launch_due.store(true, Ordering::Release);
        }
        Ok(())
    }
}

/// Serializes scans that enumerate the entire process/socket table.  Sidecars
/// are short-lived by design, so allowing a refresh and monitor pass to start
/// together needlessly doubles the Windows API work.
#[derive(Default)]
struct BackendWorkGate(Mutex<()>);

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn backend_request_impl(app: &AppHandle, request: &str) -> Result<String, String> {
    let executable = sidecar_path(app)?;
    let app_executable = std::env::current_exe().ok();
    let mut command = Command::new(executable);
    // Multiple categories may exceed the Windows command-line limit.
    command.args(["--request", "-"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // The sidecar communicates through redirected standard streams, so it
    // does not need a visible console window when V.E.R.A. is launched from
    // Explorer or the Start menu.
    #[cfg(target_os = "windows")]
    command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    if let Some(path) = app_executable { command.env("VERA_APP_EXE", path); }
    let mut child = command.spawn()
        .map_err(|error| format!("Не удалось запустить sidecar: {error}"))?;
    let written = child.stdin.take().ok_or("Нет канала для запроса")?.write_all(request.as_bytes());
    let output = child.wait_with_output().map_err(|error| error.to_string())?;
    written.map_err(|error| format!("Не удалось передать запрос: {error}"))?;
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if !output.status.success() {
        let details = if stderr.is_empty() { "без диагностического сообщения" } else { &stderr };
        return Err(format!("Sidecar завершился с ошибкой {}: {details}", output.status));
    }
    if output.stdout.is_empty() {
        let details = if stderr.is_empty() { "без диагностического сообщения" } else { &stderr };
        return Err(format!("Sidecar не вернул ответ: {details}"));
    }
    String::from_utf8(output.stdout).map_err(|_| "Sidecar вернул ответ не в UTF-8.".into())
}

/// Run an enforcement pass and treat an application-level backend error as a
/// failed pass too.  The monitor must retain its launch-cycle state in that
/// case so it can retry instead of silently skipping Kill-on-Launch rules.
fn enforcement_request(launch_cycle: bool) -> &'static str {
    if launch_cycle {
        r#"{"action":"processes.enforce","launch_cycle":true}"#
    } else {
        r#"{"action":"processes.enforce","launch_cycle":false}"#
    }
}

fn enforce_processes(app: &AppHandle, launch_cycle: bool) -> Result<(), String> {
    let response = backend_request_impl(app, enforcement_request(launch_cycle))?;
    let payload: serde_json::Value = serde_json::from_str(&response)
        .map_err(|_| "Sidecar вернул некорректный JSON.".to_string())?;
    if payload.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
        let count = payload["data"]["terminated"].as_u64().unwrap_or(0);
        if let Some(body) = app.state::<MonitorState>().notification(count) {
            // A failed notification must never repeat a launch-only pass.
            if let Err(error) = app.notification().builder().title("V.E.R.A.").body(body).show() {
                eprintln!("Не удалось показать уведомление: {error}");
            }
        }
        Ok(())
    } else {
        Err(payload
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Backend не применил правила процессов.")
            .to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::{enforcement_request, MonitorState, Ordering, SCAN_INTERVALS};

    #[test]
    fn preset_notification_changes_leave_tray_preference_alone() {
        let state = MonitorState::default();
        let mut config = serde_json::json!({
            "monitoring_enabled": true, "scan_interval_sec": 30,
            "show_notifications": true, "minimize_to_tray": false
        });
        assert!(!state.exit_on_close.load(Ordering::Acquire));
        state.apply_settings(&config).unwrap();
        assert!(state.exit_on_close.load(Ordering::Acquire));
        assert!(state.notification(0).is_none());
        assert!(state.notification(2).unwrap().contains('2'));
        config.as_object_mut().unwrap().remove("minimize_to_tray");
        config["show_notifications"] = false.into();
        state.apply_settings(&config).unwrap();
        assert!(state.notification(1).is_none());
        assert!(state.exit_on_close.load(Ordering::Acquire));
        config["minimize_to_tray"] = true.into();
        state.apply_settings(&config).unwrap();
        assert!(!state.exit_on_close.load(Ordering::Acquire));
    }

    #[test]
    fn presets_do_not_repeat_a_completed_launch_cycle() {
        let state = MonitorState::default();
        state.configure(true, 30).unwrap();
        assert!(state.launch_due.swap(false, Ordering::AcqRel));
        state.configure(true, 180).unwrap();
        assert!(!state.launch_due.load(Ordering::Acquire));
        assert_eq!(state.interval.load(Ordering::Acquire), 180);
        state.configure(false, 60).unwrap();
        state.configure(true, 60).unwrap();
        assert!(state.launch_due.load(Ordering::Acquire));
    }

    #[test]
    fn enforcement_requests_are_valid_json() {
        for launch_cycle in [true, false] {
            let request: serde_json::Value = serde_json::from_str(enforcement_request(launch_cycle))
                .expect("monitor request must be valid JSON");
            assert_eq!(request["action"], "processes.enforce");
            assert_eq!(request["launch_cycle"], launch_cycle);
        }
    }

    #[test]
    fn monitor_intervals_match_settings_options() {
        assert_eq!(SCAN_INTERVALS, [30, 60, 180, 300, 600]);
    }
}

#[tauri::command]
async fn backend_request(app: AppHandle, request: String, password: Option<String>) -> Result<String, String> {
    let password = zeroize::Zeroizing::new(password.unwrap_or_default());
    tauri::async_runtime::spawn_blocking(move || {
        let message: serde_json::Value = serde_json::from_str(&request).map_err(|e| e.to_string())?;
        let action = message["action"].as_str().ok_or("Нет команды")?;
        if (action == "settings.set" && message["values"].get("autostart").is_some()
            && message["values"]["autostart"] != true)
            || (action == "app_autostart.set" && (message["enabled"] != true || message.get("command").is_some()))
        {
            app.state::<Guard>().authorize(&password)?;
        }
        if action == "startup.toggle" && message["item"]["raw_key"].as_str()
            .is_some_and(|key| key.eq_ignore_ascii_case("V.E.R.A.")) {
            return Err("Управляйте автозапуском V.E.R.A. в настройках.".into());
        }
        if action.starts_with("assistant.") || matches!(action,
            "settings.test_provider" | "process.describe" | "processes.icons" |
            "processes.verify_signatures" | "network.public_ip") {
            return backend_request_impl(&app, &request);
        }
        // Serialize profile transitions, ordinary edits and the background monitor.
        let gate = app.state::<BackendWorkGate>();
        let _guard = gate.0.lock().map_err(|_| "Очередь backend-а недоступна.")?;
        let result = backend_request_impl(&app, &request)?;
        if matches!(action, "presets.apply" | "presets.recover" | "settings.get" | "settings.set") {
            let reply: serde_json::Value = serde_json::from_str(&result).map_err(|e| e.to_string())?;
            if reply["ok"] == true {
                let config = if action.starts_with("settings.") { &reply["data"] } else { &reply["data"]["monitoring"] };
                app.state::<MonitorState>().apply_settings(config)?;
            }
        }
        Ok(result)
    }).await.map_err(|e| e.to_string())?
}

fn request_exit(app: &AppHandle) {
    if app.state::<Guard>().needs_exit_password() {
        protection::prompt_exit(app);
    } else {
        app.exit(0);
    }
}

#[tauri::command]
fn open_process_location(path: String) -> Result<(), String> {
    let candidate = PathBuf::from(path);
    if !candidate.is_file() { return Err("Файл процесса больше не существует или путь недоступен.".into()); }
    let canonical = candidate.canonicalize().map_err(|_| "Не удалось проверить путь процесса.")?;
    Command::new("explorer.exe").arg(format!("/select,{}", canonical.display())).spawn().map_err(|_| "Не удалось открыть Проводник.")?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        // Windows can start the app from the shortcut while an autostarted
        // copy is already hidden in the notification area.  Accept the new
        // launch only as a request to restore that existing copy; otherwise
        // each process owns its own tray icon.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(MonitorState::default())
        .manage(BackendWorkGate::default())
        .setup(|app| {
            if let Err(error) = protection::start(app.handle()) {
                use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR};
                let text: Vec<u16> = error.encode_utf16().chain([0]).collect();
                unsafe {
                    MessageBoxW(std::ptr::null_mut(), text.as_ptr(), windows_sys::w!("V.E.R.A."), MB_ICONERROR);
                }
                return Err(std::io::Error::other(error).into());
            }
            let open = MenuItem::with_id(app, "open", "Открыть V.E.R.A.", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &quit])?;
            let tray_icon = app.default_window_icon().cloned().ok_or_else(|| {
                std::io::Error::other("иконка приложения недоступна для системного трея")
            })?;
            let handle = app.handle().clone();
            let tray = TrayIconBuilder::with_id("vera-tray")
                .icon(tray_icon)
                .tooltip("V.E.R.A.")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "open" => show_main_window(app),
                    "quit" => request_exit(app),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                })
                .build(app)?;
            // Tauri removes a tray icon when its handle is dropped. Keep it in
            // application state so closing the main window can reliably hide
            // V.E.R.A. to the notification area instead of ending the app.
            app.manage(tray);
            // The main window is configured as initially hidden so a logon
            // launch never flashes a window. Normal launches restore it as
            // soon as the tray is ready; autostart leaves it in the tray.
            if !is_autostart_launch() {
                show_main_window(app.handle());
            }
            thread::spawn(move || {
                let mut elapsed = 0;
                loop {
                    thread::sleep(Duration::from_secs(1));
                    let gate = handle.state::<BackendWorkGate>();
                    let Ok(_guard) = gate.0.lock() else { continue };
                    let state = handle.state::<MonitorState>();
                    if !state.enabled.load(Ordering::Acquire) {
                        elapsed = 0;
                        continue;
                    }

                    // Do the launch-only pass as soon as monitoring becomes
                    // active, then use the configured interval for permanent
                    // rules.  A failed pass keeps `first` true and retries on
                    // the next tick, instead of losing the launch-only pass.
                    let interval = state.interval.load(Ordering::Acquire).max(DEFAULT_SCAN_INTERVAL_SECONDS);
                    let first = state.launch_due.load(Ordering::Acquire);
                    elapsed += 1;
                    if first || elapsed >= interval {
                        match enforce_processes(&handle, first) {
                            Ok(()) => {
                                state.launch_due.store(false, Ordering::Release);
                                elapsed = 0;
                            }
                            Err(error) => eprintln!("Не удалось применить правила процессов: {error}"),
                        }
                    }
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                #[cfg(windows)]
                if matches!(event, tauri::WindowEvent::Destroyed) {
                    glass::shutdown();
                }
                if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    if window.state::<MonitorState>().exit_on_close.load(Ordering::Acquire) {
                        request_exit(window.app_handle());
                    } else {
                        let _ = window.emit("protection-dismiss", ());
                        let _ = window.hide();
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            sync_panel_blur, backend_request, open_process_location, protection::protection_status,
            protection::protection_action, protection::download_update, protection::install_update
        ])
        .build(tauri::generate_context!())
        .expect("failed to build V.E.R.A. desktop shell")
        .run(|app, event| {
            if let tauri::RunEvent::ExitRequested { api, .. } = event {
                if app.state::<Guard>().needs_exit_password() {
                    api.prevent_exit();
                    protection::prompt_exit(app);
                }
            }
        });
}
