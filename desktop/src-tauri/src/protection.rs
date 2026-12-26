//! Password gate for the local Windows session. Never pass credentials to the
//! Python sidecar, presets, notifications or the public status response.
use ring::{
    pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs,
    io::Write,
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager};
use zeroize::Zeroizing;

mod launch;
#[cfg(test)]
mod tests;
mod windows;

const ROUNDS: NonZeroU32 = NonZeroU32::new(600_000).unwrap();
const ERROR: &str = "Защита приложений недоступна.";
const INVALID_FILE: &str = "Не удалось прочитать protection.json. Проверьте файл защиты V.E.R.A.";

#[derive(Clone, Serialize, Deserialize)]
struct Credential {
    salt: [u8; 16],
    verifier: [u8; 32],
}

impl Credential {
    fn new(password: &str) -> Result<Self, String> {
        if password.trim().chars().count() < 8 || password.chars().count() > 128 {
            return Err("Введите пароль длиной от 8 до 128 символов.".into());
        }
        let mut salt = [0; 16];
        SystemRandom::new().fill(&mut salt).map_err(|_| ERROR)?;
        let mut verifier = [0; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            ROUNDS,
            &salt,
            password.as_bytes(),
            &mut verifier,
        );
        Ok(Self { salt, verifier })
    }

    fn matches(&self, password: &str) -> bool {
        password.len() <= 512
            && pbkdf2::verify(
                pbkdf2::PBKDF2_HMAC_SHA256,
                ROUNDS,
                &self.salt,
                password.as_bytes(),
                &self.verifier,
            )
            .is_ok()
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Config {
    credential: Option<Credential>,
    enabled: bool,
    apps: Vec<String>,
    #[serde(default)]
    launch_locks: HashMap<String, launch::Stamp>,
}

fn key(path: &str) -> String {
    path.strip_prefix(r"\\?\").unwrap_or(path).to_lowercase()
}

fn allowed_target(path: &str) -> bool {
    let file = Path::new(path);
    let name = file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    file.is_absolute()
        && name.ends_with(".exe")
        && !matches!(
            name.as_str(),
            "vera.exe"
                | "vera-desktop.exe"
                | "vera-backend.exe"
                | super::SIDECAR_EXECUTABLE
                | "msedgewebview2.exe"
                | "explorer.exe"
                | "taskmgr.exe"
                | "dwm.exe"
                | "csrss.exe"
                | "winlogon.exe"
                | "logonui.exe"
                | "wininit.exe"
                | "sihost.exe"
                | "svchost.exe"
                | "services.exe"
                | "lsass.exe"
                | "smss.exe"
                | "consent.exe"
                | "conhost.exe"
                | "shellexperiencehost.exe"
                | "startmenuexperiencehost.exe"
                | "applicationframehost.exe"
                | "runtimebroker.exe"
                | "searchhost.exe"
                | "credentialuibroker.exe"
                | "systemsettings.exe"
        )
        && !std::env::current_exe().is_ok_and(|p| key(&p.to_string_lossy()) == key(path))
}

impl Config {
    fn add(&mut self, path: &str) -> Result<(), String> {
        let file = Path::new(path)
            .canonicalize()
            .map_err(|_| "Выберите доступный файл .exe.")?;
        let path = file.to_str().ok_or("Неподдерживаемый путь к файлу.")?;
        let path = path.strip_prefix(r"\\?\").unwrap_or(path);
        if !file.is_file() || !allowed_target(path) || path.starts_with(r"\\") {
            return Err(
                "Выберите локальное приложение .exe, кроме V.E.R.A. и компонентов Windows.".into(),
            );
        }
        if self.apps.iter().any(|p| key(p) == key(path)) {
            return Err("Приложение уже в списке.".into());
        }
        self.apps.push(path.to_string());
        Ok(())
    }

    fn load(path: &Path) -> Result<Self, String> {
        let bytes = match fs::read(path) {
            Ok(data) => data,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(_) => return Err(INVALID_FILE.into()),
        };
        let config: Self = serde_json::from_slice(&bytes).map_err(|_| INVALID_FILE)?;
        if config.credential.is_none() && (config.enabled || !config.apps.is_empty())
            || config.apps.iter().any(|p| !allowed_target(p))
            || config
                .launch_locks
                .keys()
                .any(|id| !config.enabled || !config.apps.iter().any(|p| key(p) == *id))
        {
            return Err(INVALID_FILE.into());
        }
        Ok(config)
    }

    fn save(&self, path: &Path) -> Result<(), String> {
        let save = || -> std::io::Result<()> {
            let dir = path.parent().unwrap();
            fs::create_dir_all(dir)?;
            let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
            tmp.write_all(&serde_json::to_vec_pretty(self)?)?;
            tmp.as_file().sync_all()?;
            tmp.persist(path)?;
            Ok(())
        };
        save().map_err(|_| "Не удалось сохранить защиту. Изменения не применены.".into())
    }
}

#[derive(Default)]
struct Attempts {
    failures: u32,
    retry: Option<Instant>,
}

impl Attempts {
    fn check(&mut self, credential: &Credential, password: &str) -> Result<(), String> {
        if let Some(wait) = self
            .retry
            .and_then(|at| at.checked_duration_since(Instant::now()))
        {
            return Err(format!(
                "Повторите попытку через {} сек.",
                wait.as_secs() + 1
            ));
        }
        if !credential.matches(password) {
            self.failures += 1;
            if self.failures >= 5 {
                self.retry = Some(Instant::now() + Duration::from_secs(30));
                return Err("Слишком много ошибок. Повторите попытку через 30 секунд.".into());
            }
            return Err("Неверный пароль.".into());
        }
        *self = Self::default();
        Ok(())
    }
}

#[derive(Default)]
struct Session {
    config: Config,
    // Keys here and in the window tracker are case-insensitive, full paths.
    unlocked: HashMap<String, Instant>,
    windows: windows::Tracker,
    quitting: bool,
    exit_pending: bool,
}

impl Session {
    fn locked(&self, id: &str) -> bool {
        !self.quitting
            && self.config.enabled
            && !self.unlocked.contains_key(id)
            && self.config.apps.iter().any(|p| key(p) == id)
    }

    fn public(&self) -> Value {
        let now = Instant::now();
        let apps: Vec<_> = self.config.apps.iter().map(|path| {
            let id = key(path);
            json!({
                "path": path,
                "hidden": self.windows.count(&id),
                "unavailable": self.windows.failed.contains(&id),
                "launchLocked": self.config.launch_locks.contains_key(&id),
                "remaining": self.unlocked.get(&id).map(|at| at.saturating_duration_since(now).as_secs() + 1),
            })
        }).collect();
        json!({"configured": self.config.credential.is_some(), "enabled": self.config.enabled,
               "apps": apps, "exitPending": self.exit_pending})
    }

    fn apply(&mut self, config: Config) {
        self.config = config;
        self.unlocked
            .retain(|id, _| self.config.enabled && self.config.apps.iter().any(|p| key(p) == *id));
        self.restore_released();
    }

    fn restore_released(&mut self) {
        let mut tracker = std::mem::take(&mut self.windows);
        tracker.restore(|id| !self.locked(id));
        self.windows = tracker;
    }

    fn expire(&mut self, now: Instant) -> bool {
        let before = self.unlocked.len();
        self.unlocked.retain(|_, until| *until > now);
        self.unlocked.len() != before
    }
}

pub struct Guard {
    file: PathBuf,
    // Slow password checks are serialized separately from window events.
    attempts: Mutex<Attempts>,
    session: Mutex<Session>,
}

impl Guard {
    fn open(file: PathBuf) -> Result<Self, String> {
        let config = Config::load(&file)?;
        Ok(Self {
            file,
            attempts: Mutex::default(),
            session: Mutex::new(Session {
                config,
                ..Default::default()
            }),
        })
    }

    fn status(&self) -> Result<Value, String> {
        let (mut data, locks) = {
            let s = self.session.lock().map_err(|_| ERROR)?;
            (s.public(), s.config.launch_locks.clone())
        };
        // A program update may replace the file while V.E.R.A. is closed.
        for row in data["apps"].as_array_mut().ok_or(ERROR)? {
            let path = row["path"].as_str().ok_or(ERROR)?;
            if let Some(stamp) = locks.get(&key(path)) {
                let result = launch::Target::open(path, Some(stamp), false).and_then(|f| f.check());
                if let Err(message) = result {
                    row["launchError"] = message.into();
                }
            }
        }
        Ok(data)
    }

    fn credential(&self) -> Result<Option<Credential>, String> {
        Ok(self
            .session
            .lock()
            .map_err(|_| ERROR)?
            .config
            .credential
            .clone())
    }

    pub fn authorize(&self, password: &str) -> Result<(), String> {
        let mut attempts = self.attempts.lock().map_err(|_| ERROR)?;
        if let Some(credential) = self.credential()? {
            attempts.check(&credential, password)?;
        }
        Ok(())
    }

    fn action(
        &self,
        action: &str,
        password: &str,
        new_password: &str,
        path: &str,
        minutes: u32,
    ) -> Result<Value, String> {
        let mut attempts = self.attempts.lock().map_err(|_| ERROR)?;
        let mut config = self.session.lock().map_err(|_| ERROR)?.config.clone();
        match (&config.credential, action) {
            (Some(_), "setup") => return Err("Пароль уже задан.".into()),
            (None, "setup" | "quit" | "cancel_exit") => {}
            (None, _) => return Err("Сначала задайте пароль.".into()),
            (Some(_), "lock" | "cancel_exit") => {}
            (Some(credential), _) => attempts.check(credential, password)?,
        }
        let id = key(path);
        let exists = config.apps.iter().any(|p| key(p) == id);
        if (matches!(action, "reset" | "disable") && !config.launch_locks.is_empty())
            || (action == "remove" && config.launch_locks.contains_key(&id))
        {
            return Err("Сначала снимите запрет запуска Windows для защищённых файлов.".into());
        }
        if matches!(action, "restrict" | "release" | "forget" | "launch") {
            let path = config
                .apps
                .iter()
                .find(|p| key(p) == id)
                .ok_or("Приложение не найдено.")?
                .clone();
            if !config.enabled {
                return Err("Сначала включите защиту.".into());
            }
            let expected = config.launch_locks.get(&id);
            if action == "restrict" && expected.is_none() {
                let target = launch::Target::open(&path, None, true)?;
                target.preflight()?;
                // Make the recovery record durable before changing permissions.
                config.launch_locks.insert(id.clone(), target.stamp.clone());
                config.save(&self.file)?;
                let mut s = self.session.lock().map_err(|_| ERROR)?;
                s.unlocked.remove(&id);
                s.apply(config);
                drop(s);
                target.restrict()?;
                return self.status();
            }
            let stamp = expected.ok_or("Нет запрета запуска для этого файла.")?;
            match action {
                "launch" if matches!(minutes, 5 | 15 | 30) => {
                    let target = launch::Target::open(&path, Some(stamp), true)?;
                    target.start_once()?;
                    let mut s = self.session.lock().map_err(|_| ERROR)?;
                    s.unlocked.insert(
                        id,
                        Instant::now() + Duration::from_secs(u64::from(minutes) * 60),
                    );
                    s.restore_released();
                }
                "release" => {
                    let target = launch::Target::open(&path, Some(stamp), true)?;
                    target.release()?;
                    config.launch_locks.remove(&id);
                    if let Err(error) = config.save(&self.file) {
                        target.restrict().map_err(|_| {
                            "Проверьте запрет запуска. Не удалось сохранить изменения."
                        })?;
                        return Err(error);
                    }
                    self.session.lock().map_err(|_| ERROR)?.apply(config);
                }
                "forget" => {
                    launch::Target::can_forget(&path, stamp)?;
                    config.launch_locks.remove(&id);
                    config.save(&self.file)?;
                    self.session.lock().map_err(|_| ERROR)?.apply(config);
                }
                _ => return Err("Недоступное действие защиты.".into()),
            }
            return self.status();
        }
        match action {
            "quit" | "cancel_exit" | "lock" | "unlock" => {
                let mut s = self.session.lock().map_err(|_| ERROR)?;
                match action {
                    "quit" => {
                        s.quitting = true;
                        s.restore_released();
                    }
                    "cancel_exit" => s.exit_pending = false,
                    "lock" if exists => {
                        s.unlocked.remove(&id);
                    }
                    "unlock" if exists && config.enabled && matches!(minutes, 5 | 15 | 30) => {
                        s.unlocked.insert(
                            id,
                            Instant::now() + Duration::from_secs(u64::from(minutes) * 60),
                        );
                        s.restore_released();
                    }
                    _ => return Err("Проверьте приложение и время доступа.".into()),
                }
                return Ok(s.public());
            }
            "setup" => {
                config.credential = Some(Credential::new(new_password)?);
                config.enabled = true;
                if !path.is_empty() {
                    config.add(path)?;
                }
            }
            "add" => config.add(path)?,
            "remove" if exists => config.apps.retain(|p| key(p) != id),
            "enable" => config.enabled = true,
            "disable" => config.enabled = false,
            "change" => config.credential = Some(Credential::new(new_password)?),
            "reset" if !config.enabled => config = Config::default(),
            _ => return Err("Недоступное действие защиты.".into()),
        }
        config.save(&self.file)?;
        let mut s = self.session.lock().map_err(|_| ERROR)?;
        s.apply(config);
        Ok(s.public())
    }

    pub fn needs_exit_password(&self) -> bool {
        self.session
            .lock()
            .map(|s| s.config.credential.is_some() && !s.quitting)
            .unwrap_or(true)
    }
}

pub fn start(app: &AppHandle) -> Result<(), String> {
    let dir = ["VERA_DATA_DIR", "KRISTINA_DATA_DIR"]
        .into_iter()
        .filter_map(std::env::var_os)
        .find(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|p| p.join(".vera")))
        .ok_or(ERROR)?;
    app.manage(Guard::open(dir.join("protection.json"))?);
    windows::start(app.clone())
}

pub fn prompt_exit(app: &AppHandle) {
    let guard = app.state::<Guard>();
    if let Ok(mut s) = guard.session.lock() {
        s.exit_pending = true;
    }
    super::show_main_window(app);
    let _ = app.emit("protection-exit", ());
}

// The Windows updater exits directly. Only expose check to JS and bind the
// signature-verified bytes to their original Update in a native resource.
struct Download(std::sync::Arc<tauri_plugin_updater::Update>, Vec<u8>);
impl tauri::Resource for Download {}

#[tauri::command]
pub async fn download_update(webview: tauri::Webview, rid: u32) -> Result<u32, String> {
    let update = webview
        .resources_table()
        .get::<tauri_plugin_updater::Update>(rid)
        .map_err(|e| e.to_string())?;
    let bytes = update
        .download(|_, _| {}, || {})
        .await
        .map_err(|e| e.to_string())?;
    Ok(webview.resources_table().add(Download(update, bytes)))
}

#[tauri::command]
pub async fn install_update(
    webview: tauri::Webview,
    rid: u32,
    password: Option<String>,
) -> Result<(), String> {
    let password = Zeroizing::new(password.unwrap_or_default());
    let download = webview
        .resources_table()
        .get::<Download>(rid)
        .map_err(|e| e.to_string())?;
    tauri::async_runtime::spawn_blocking(move || {
        let guard = webview.state::<Guard>();
        guard.action("quit", &password, "", "", 0)?;
        let result = download.0.install(&download.1).map_err(|e| e.to_string());
        // On Windows a successful install never returns.
        guard.session.lock().map_err(|_| ERROR)?.quitting = false;
        windows::rescan();
        result
    })
    .await
    .map_err(|_| ERROR.to_string())?
}

#[tauri::command]
pub async fn protection_status(app: AppHandle) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || app.state::<Guard>().status())
        .await
        .map_err(|_| ERROR.to_string())?
}

#[tauri::command]
pub async fn protection_action(
    app: AppHandle,
    action: String,
    password: Option<String>,
    new_password: Option<String>,
    path: Option<String>,
    minutes: Option<u32>,
) -> Result<Value, String> {
    let password = Zeroizing::new(password.unwrap_or_default());
    let new_password = Zeroizing::new(new_password.unwrap_or_default());
    tauri::async_runtime::spawn_blocking(move || {
        let result = app.state::<Guard>().action(
            &action,
            &password,
            &new_password,
            path.as_deref().unwrap_or_default(),
            minutes.unwrap_or_default(),
        )?;
        if action == "quit" {
            app.exit(0);
        } else {
            windows::rescan();
        }
        Ok(result)
    })
    .await
    .map_err(|_| ERROR.to_string())?
}
