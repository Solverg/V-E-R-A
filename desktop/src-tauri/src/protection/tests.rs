use super::*;

const PASSWORD: &str = "тестовый пароль";
const UPDATED: &str = "другой пароль 2";

#[test]
fn password_required_for_exit_and_all_ways_to_weaken_protection() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("protection.json");
    let exe = dir.path().join("Example.EXE");
    fs::write(&exe, b"test").unwrap();
    let guard = Guard::open(file.clone()).unwrap();
    assert!(!guard.needs_exit_password());
    assert!(guard.action("setup", "", "short", "", 0).is_err());
    let status = guard
        .action("setup", "", PASSWORD, exe.to_str().unwrap(), 0)
        .unwrap();
    let path = status["apps"][0]["path"].as_str().unwrap();
    assert!(guard.needs_exit_password());
    let stored = fs::read_to_string(&file).unwrap();
    assert!(!stored.contains(PASSWORD));
    for field in ["salt", "verifier", "credential", PASSWORD] {
        assert!(!status.to_string().contains(field));
    }
    assert!(guard.action("setup", "", UPDATED, "", 0).is_err());
    for op in [
        "disable", "remove", "reset", "change", "quit", "unlock", "add",
    ] {
        let reopened = Guard::open(file.clone()).unwrap();
        assert!(
            reopened.action(op, "wrong", UPDATED, path, 5).is_err(),
            "{op}"
        );
        assert_eq!(reopened.status().unwrap(), status);
        assert!(reopened.needs_exit_password());
    }
    assert_eq!(fs::read_to_string(&file).unwrap(), stored);
    guard.action("change", PASSWORD, UPDATED, "", 0).unwrap();
    let reopened = Guard::open(file.clone()).unwrap();
    assert!(reopened.authorize(PASSWORD).is_err());
    assert!(reopened.action("reset", UPDATED, "", "", 0).is_err());
    let off = reopened.action("disable", UPDATED, "", "", 0).unwrap();
    assert_eq!(off["enabled"], false);
    assert!(reopened.needs_exit_password());
    assert!(reopened.action("quit", "", "", "", 0).is_err());
    reopened.action("quit", UPDATED, "", "", 0).unwrap();
    assert!(!reopened.needs_exit_password());
    let reopened = Guard::open(file).unwrap();
    assert!(reopened.needs_exit_password());
    assert!(reopened.action("reset", "wrong", "", "", 0).is_err());
    let status = reopened.action("reset", UPDATED, "", "", 0).unwrap();
    assert_eq!(status["apps"], json!([]));
    assert!(!reopened.needs_exit_password());
}

#[test]
fn grants_are_per_path_ephemeral_and_revocable() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("protection.json");
    let guard = Guard::open(file.clone()).unwrap();
    let mut paths = Vec::new();
    for folder in ["one", "two"] {
        let folder = dir.path().join(folder);
        fs::create_dir(&folder).unwrap();
        let path = folder.join("same.exe");
        fs::write(&path, b"test").unwrap();
        paths.push(path.to_str().unwrap().to_string());
    }
    guard.action("setup", "", PASSWORD, &paths[0], 0).unwrap();
    let status = guard.action("add", PASSWORD, "", &paths[1], 0).unwrap();
    let first = key(status["apps"][0]["path"].as_str().unwrap());
    let second = key(status["apps"][1]["path"].as_str().unwrap());
    assert!(guard.action("add", PASSWORD, "", &paths[0], 0).is_err());
    assert!(guard.action("unlock", PASSWORD, "", &first, 0).is_err());
    guard
        .action("unlock", PASSWORD, "", &first.to_uppercase(), 5)
        .unwrap();
    {
        let mut s = guard.session.lock().unwrap();
        assert!(!s.locked(&first));
        assert!(s.locked(&second));
        assert!(Guard::open(file)
            .unwrap()
            .session
            .lock()
            .unwrap()
            .locked(&first));
        assert!(s.expire(Instant::now() + Duration::from_secs(301)));
        assert!(s.locked(&first));
    }
    guard.action("unlock", PASSWORD, "", &first, 15).unwrap();
    guard.action("lock", "", "", &first, 0).unwrap();
    assert!(guard.session.lock().unwrap().locked(&first));
    guard.action("unlock", PASSWORD, "", &first, 30).unwrap();
    guard.action("disable", PASSWORD, "", "", 0).unwrap();
    guard.action("enable", PASSWORD, "", "", 0).unwrap();
    assert!(guard.session.lock().unwrap().locked(&first));
    fs::remove_file(&paths[0]).unwrap();
    guard.action("remove", PASSWORD, "", &first, 0).unwrap();
    assert_eq!(guard.status().unwrap()["apps"].as_array().unwrap().len(), 1);
}

#[test]
fn rejects_corruption_unsafe_targets_and_failed_saves() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("protection.json");
    let guard = Guard::open(file.clone()).unwrap();
    for name in [
        "vera-desktop.exe",
        "explorer.exe",
        "taskmgr.exe",
        "msedgewebview2.exe",
        "data.txt",
    ] {
        let path = dir.path().join(name);
        fs::write(&path, b"test").unwrap();
        assert!(Config::default().add(path.to_str().unwrap()).is_err());
    }
    fs::create_dir(&file).unwrap();
    assert!(guard.action("setup", "", PASSWORD, "", 0).is_err());
    assert!(!guard.needs_exit_password());
    fs::remove_dir(&file).unwrap();
    fs::write(&file, b"{").unwrap();
    assert!(Guard::open(file.clone()).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"{");
}

#[test]
fn repeated_errors_throttle_even_correct_attempts_until_timeout() {
    let credential = Credential::new(PASSWORD).unwrap();
    let mut attempts = Attempts::default();
    for _ in 0..5 {
        assert!(attempts.check(&credential, "bad").is_err());
    }
    assert!(attempts.check(&credential, PASSWORD).is_err());
    attempts.retry = Some(Instant::now() - Duration::from_secs(1));
    assert!(attempts.check(&credential, PASSWORD).is_ok());
    assert_eq!(attempts.failures, 0);
}
