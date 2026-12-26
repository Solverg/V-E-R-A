use super::*;
use crate::protection::Guard;
use std::{fs, process::Command, thread, time::Duration};

const PASSWORD: &str = "test-local-only";

fn enter(guard: &Guard, path: &str, action: &str) -> Result<(), String> {
    guard
        .action(action, PASSWORD, PASSWORD, path, 5)
        .map(|_| ())
}

fn assert_denied(path: &str) {
    let error = Command::new(path)
        .status()
        .expect_err("Windows must refuse CreateProcess");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
}

#[test]
fn ntfs_execute_restriction_survives_exit_and_can_be_removed() {
    // Never target an installed program. Compile a private, disposable fixture.
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("sample.rs");
    let exe = dir.path().join("example.exe");
    let marker = exe.with_extension("ran");
    let path = exe.to_str().unwrap();
    fs::write(&source, r#"#![windows_subsystem = "windows"]
        fn main() { std::fs::write(std::env::current_exe().unwrap().with_extension("ran"), b"ok").unwrap(); }"#).unwrap();
    assert!(Command::new("rustc")
        .arg(&source)
        .arg("-o")
        .arg(&exe)
        .status()
        .unwrap()
        .success());
    let settings = dir.path().join("protection.json");
    let guard = Guard::open(settings.clone()).unwrap();
    enter(&guard, path, "setup").unwrap();
    let original = Target::open(path, None, false)
        .unwrap()
        .permissions()
        .unwrap()
        .entries;
    assert!(guard.action("restrict", "bad", "", path, 0).is_err());
    enter(&guard, path, "restrict").unwrap();
    assert!(guard.status().unwrap()["apps"][0]["launchError"].is_null());
    drop(guard);
    assert_denied(path);
    assert!(!marker.exists());
    let guard = Guard::open(settings.clone()).unwrap();
    for op in ["disable", "reset", "remove", "forget"] {
        assert!(enter(&guard, path, op).is_err(), "{op}");
    }
    for op in ["release", "launch"] {
        assert!(guard.action(op, "wrong", "", path, 5).is_err());
    }
    assert_denied(path);
    if require_standard_token().is_ok() {
        enter(&guard, path, "launch").unwrap();
        for _ in 0..100 {
            if marker.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(marker.exists());
    }
    assert_denied(path);
    enter(&guard, path, "quit").unwrap();
    drop(guard);
    assert_denied(path);
    let guard = Guard::open(settings).unwrap();
    enter(&guard, path, "release").unwrap();
    assert!(Command::new(path).status().unwrap().success());
    let after = Target::open(path, None, false)
        .unwrap()
        .permissions()
        .unwrap()
        .entries;
    assert_eq!(original, after);
}

#[test]
fn failed_launch_relocks_and_replacement_is_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("sample.exe");
    let path = exe.to_str().unwrap();
    fs::write(&exe, b"not executable").unwrap();
    let guard = Guard::open(dir.path().join("protection.json")).unwrap();
    enter(&guard, path, "setup").unwrap();
    enter(&guard, path, "restrict").unwrap();
    assert!(enter(&guard, path, "launch").is_err());
    assert_denied(path);
    let old = dir.path().join("old.exe");
    fs::rename(&exe, &old).unwrap();
    fs::write(&exe, b"different").unwrap();
    assert!(guard.status().unwrap()["apps"][0]["launchError"].is_string());
    assert!(enter(&guard, path, "release").is_err());
    assert!(enter(&guard, path, "launch").is_err());
    Target::open(path, None, false)
        .unwrap()
        .preflight()
        .unwrap();
    assert_denied(old.to_str().unwrap());
    fs::remove_file(&exe).unwrap();
    fs::rename(&old, &exe).unwrap();
    enter(&guard, path, "release").unwrap();
}

#[test]
fn no_hard_links_or_adoption_of_preexisting_restrictions() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sample.exe");
    fs::write(&file, b"test").unwrap();
    let path = file.to_str().unwrap();
    let other = dir.path().join("second.exe");
    fs::hard_link(&file, &other).unwrap();
    assert!(Target::open(path, None, true).is_err());
    fs::remove_file(&other).unwrap();
    let target = Target::open(path, None, true).unwrap();
    target.restrict().unwrap();
    let guard = Guard::open(dir.path().join("protection.json")).unwrap();
    enter(&guard, path, "setup").unwrap();
    assert!(enter(&guard, path, "restrict").is_err());
    assert!(enter(&guard, path, "release").is_err());
    assert_denied(path);
    target.release().unwrap();
}

#[test]
fn failed_save_and_temporary_sharing_conflict_preserve_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sample.exe");
    let settings = dir.path().join("protection.json");
    let path = file.to_str().unwrap();
    fs::write(&file, b"fixture").unwrap();
    let guard = Guard::open(settings.clone()).unwrap();
    enter(&guard, path, "setup").unwrap();
    fs::remove_file(&settings).unwrap();
    fs::create_dir(&settings).unwrap();
    assert!(enter(&guard, path, "restrict").is_err());
    Target::open(path, None, false)
        .unwrap()
        .preflight()
        .unwrap();
    fs::remove_dir(&settings).unwrap();
    enter(&guard, path, "restrict").unwrap();
    let busy = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(path)
        .unwrap();
    assert!(enter(&guard, path, "forget").is_err());
    drop(busy);
    fs::remove_file(&settings).unwrap();
    fs::create_dir(&settings).unwrap();
    assert!(enter(&guard, path, "release").is_err());
    assert_denied(path);
    fs::remove_dir(&settings).unwrap();
    enter(&guard, path, "release").unwrap();
    Target::open(path, None, false)
        .unwrap()
        .preflight()
        .unwrap();
}
