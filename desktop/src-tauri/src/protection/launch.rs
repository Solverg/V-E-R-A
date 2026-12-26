//! Opt-in, per-file NTFS execute restriction. No elevation, service, registry
//! modifications, or changes to parent folders. The DACL always comes from the
//! open object; configuration data is never interpreted as a security descriptor.
use super::{allowed_target, key};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    mem::{size_of, size_of_val},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{LocalFree, ERROR_SUCCESS, HANDLE},
    Security::{
        Authorization::{GetSecurityInfo, SetSecurityInfo, SE_FILE_OBJECT},
        *,
    },
    Storage::FileSystem::*,
    System::{
        Threading::{GetCurrentProcess, OpenProcessToken},
        WindowsProgramming::DRIVE_FIXED,
    },
};

#[cfg(test)]
mod tests;

const UNSUPPORTED: &str = "Нужен личный файл .exe на локальном диске NTFS вне системных папок.";
const CANNOT_EDIT: &str =
    "Недостаточно прав. Выберите файл, который принадлежит текущему пользователю.";
const CHANGED: &str = "Файл или его разрешения изменились. Проверьте права файла в Windows.";
const ACL_ERROR: &str = "Не удалось проверить разрешения файла в Windows.";
const NOT_BLOCKED: &str = "Запрет запуска не подтверждён. Проверьте разрешения файла.";
const READ_INFO: u32 = READ_CONTROL | FILE_READ_ATTRIBUTES;
const MISSING: &str = "Файл перемещён или удалён.";

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Stamp {
    volume: u32,
    index: u64,
    created: u64,
}

pub(super) struct Target {
    file: File,
    pub stamp: Stamp,
    path: String,
}

fn open_file(path: &str, rights: u32) -> std::io::Result<File> {
    OpenOptions::new()
        .access_mode(rights)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

fn token() -> Result<OwnedHandle, String> {
    unsafe {
        let mut handle = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) == 0 {
            return Err(ACL_ERROR.into());
        }
        Ok(OwnedHandle::from_raw_handle(handle))
    }
}

fn user_owns(owner: PSID) -> Result<bool, String> {
    let token = token()?;
    // TOKEN_USER and the variable-length SID are returned in the same buffer.
    let mut data = [0usize; 128];
    let mut used = 0;
    unsafe {
        if owner.is_null()
            || GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                data.as_mut_ptr().cast(),
                size_of_val(&data) as u32,
                &mut used,
            ) == 0
        {
            return Err(ACL_ERROR.into());
        }
        let user = &*data.as_ptr().cast::<TOKEN_USER>();
        Ok(EqualSid(user.User.Sid, owner) != 0)
    }
}

fn require_standard_token() -> Result<(), String> {
    let token = token()?;
    let mut elevation = TOKEN_ELEVATION::default();
    let mut used = 0;
    unsafe {
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of_val(&elevation) as u32,
            &mut used,
        ) == 0
            || elevation.TokenIsElevated != 0
        {
            return Err("Для разового запуска откройте V.E.R.A. без прав администратора.".into());
        }
    }
    Ok(())
}

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

// Store ACEs as aligned, opaque copies. This preserves inherited entries and
// unrelated permissions, including ACE types we don't need to interpret.
type Entry = Vec<u32>;

fn entries(acl: &ACL) -> Result<Vec<Entry>, String> {
    let mut result = Vec::new();
    for i in 0..acl.AceCount {
        let mut entry = null_mut();
        unsafe {
            if GetAce(acl, i as u32, &mut entry) == 0 || entry.is_null() {
                return Err(ACL_ERROR.into());
            }
            let size = (*entry.cast::<ACE_HEADER>()).AceSize as usize;
            if size < size_of::<ACE_HEADER>() || size % 4 != 0 {
                return Err(ACL_ERROR.into());
            }
            result.push(std::slice::from_raw_parts(entry.cast::<u32>(), size / 4).to_vec());
        }
    }
    Ok(result)
}

struct Permissions {
    revision: u32,
    marker: Entry,
    entries: Vec<Entry>,
}

impl Permissions {
    fn read(handle: HANDLE) -> Result<Self, String> {
        let mut owner = null_mut();
        let mut acl = null_mut();
        let mut descriptor = Descriptor(null_mut());
        // GetSecurityInfo keeps owner and DACL alive until LocalFree.
        unsafe {
            if GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut acl,
                null_mut(),
                &mut descriptor.0,
            ) != ERROR_SUCCESS
                || acl.is_null()
                || IsValidAcl(acl) == 0
                || (*acl).AceCount == 0
            {
                return Err(ACL_ERROR.into());
            }
            if !user_owns(owner)? {
                return Err(CANNOT_EDIT.into());
            }
            let revision = (*acl).AclRevision as u32;
            let mut scratch = [0u32; 32];
            let marker_acl = scratch.as_mut_ptr().cast::<ACL>();
            if InitializeAcl(marker_acl, size_of_val(&scratch) as u32, revision) == 0
                || AddAccessDeniedAceEx(marker_acl, revision, 0, FILE_EXECUTE, owner) == 0
            {
                return Err(ACL_ERROR.into());
            }
            Ok(Self {
                revision,
                marker: entries(&*marker_acl)?.pop().ok_or(ACL_ERROR)?,
                entries: entries(&*acl)?,
            })
        }
    }

    fn blocked(&self) -> Result<bool, String> {
        let count = self.entries.iter().filter(|e| **e == self.marker).count();
        match count {
            0 => Ok(false),
            1 if self.entries.len() > 1 && self.entries[0] == self.marker => Ok(true),
            _ => Err(CHANGED.into()),
        }
    }

    fn write(&self, handle: HANDLE, updated: &[Entry]) -> Result<(), String> {
        if updated.is_empty() {
            return Err(CHANGED.into());
        }
        let words = size_of::<ACL>() / 4 + updated.iter().map(Vec::len).sum::<usize>();
        if words > u16::MAX as usize / 4 {
            return Err(ACL_ERROR.into());
        }
        let mut storage = vec![0u32; words];
        let acl = storage.as_mut_ptr().cast::<ACL>();
        unsafe {
            if InitializeAcl(acl, (words * 4) as u32, self.revision) == 0 {
                return Err(ACL_ERROR.into());
            }
            for entry in updated {
                if AddAce(
                    acl,
                    self.revision,
                    u32::MAX,
                    entry.as_ptr().cast(),
                    (entry.len() * 4) as u32,
                ) == 0
                {
                    return Err(ACL_ERROR.into());
                }
            }
            if IsValidAcl(acl) == 0 || Self::read(handle)?.entries != self.entries {
                return Err(CHANGED.into());
            }
            if SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                acl,
                null(),
            ) != ERROR_SUCCESS
            {
                return Err(CANNOT_EDIT.into());
            }
        }
        Ok(())
    }
}

impl Target {
    pub fn open(path: &str, expected: Option<&Stamp>, write: bool) -> Result<Self, String> {
        let lower = key(path);
        if !allowed_target(path)
            || !matches!(
                path.as_bytes(),
                [b'a'..=b'z' | b'A'..=b'Z', b':', b'\\', ..]
            )
            || path[2..].contains(':')
            || [
                "SystemRoot",
                "ProgramFiles",
                "ProgramFiles(x86)",
                "ProgramData",
            ]
            .iter()
            .filter_map(std::env::var_os)
            .any(|p| Path::new(&lower).starts_with(key(&p.to_string_lossy())))
        {
            return Err(UNSUPPORTED.into());
        }
        let rights = READ_INFO | if write { WRITE_DAC } else { 0 };
        let file = open_file(path, rights).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => MISSING,
            std::io::ErrorKind::PermissionDenied => CANNOT_EDIT,
            _ => "Не удалось открыть файл. Закройте приложение и повторите попытку.",
        })?;
        let handle = file.as_raw_handle();
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        let mut fs = [0u16; 32];
        let root: Vec<_> = path[..3].encode_utf16().chain([0]).collect();
        let mut final_path = [0u16; 32768];
        unsafe {
            let n = GetFinalPathNameByHandleW(
                handle,
                final_path.as_mut_ptr(),
                final_path.len() as u32,
                0,
            ) as usize;
            if n == 0
                || n >= final_path.len()
                || key(&String::from_utf16_lossy(&final_path[..n])) != lower
                || GetDriveTypeW(root.as_ptr()) != DRIVE_FIXED
                || GetVolumeInformationByHandleW(
                    handle,
                    null_mut(),
                    0,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    fs.as_mut_ptr(),
                    fs.len() as u32,
                ) == 0
                || String::from_utf16_lossy(&fs).trim_end_matches('\0') != "NTFS"
                || GetFileInformationByHandle(handle, &mut info) == 0
                || info.nNumberOfLinks != 1
                || info.dwFileAttributes
                    & (FILE_ATTRIBUTE_DIRECTORY
                        | FILE_ATTRIBUTE_REPARSE_POINT
                        | FILE_ATTRIBUTE_SYSTEM)
                    != 0
            {
                return Err(UNSUPPORTED.into());
            }
        }
        let stamp = Stamp {
            volume: info.dwVolumeSerialNumber,
            index: ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
            created: ((info.ftCreationTime.dwHighDateTime as u64) << 32)
                | info.ftCreationTime.dwLowDateTime as u64,
        };
        if expected.is_some_and(|s| *s != stamp) {
            return Err(CHANGED.into());
        }
        Ok(Self {
            file,
            stamp,
            path: path.into(),
        })
    }

    fn permissions(&self) -> Result<Permissions, String> {
        Permissions::read(self.file.as_raw_handle())
    }

    pub fn can_forget(path: &str, stamp: &Stamp) -> Result<(), String> {
        // A temporary sharing or permission error must not orphan a live rule.
        match Self::open(path, None, false) {
            Err(error) if error == MISSING => Ok(()),
            Err(error) => Err(error),
            Ok(target) if target.stamp != *stamp => Ok(()),
            Ok(target) => {
                if target.permissions()?.blocked()? {
                    return Err("Запрет ещё действует. Сначала снимите его.".into());
                }
                Ok(())
            }
        }
    }

    pub fn check(&self) -> Result<(), String> {
        if !self.permissions()?.blocked()?
            || open_file(&self.path, FILE_EXECUTE)
                .err()
                .and_then(|e| e.raw_os_error())
                != Some(5)
        {
            return Err(NOT_BLOCKED.into());
        }
        Ok(())
    }

    pub fn preflight(&self) -> Result<(), String> {
        if self.permissions()?.blocked()? || open_file(&self.path, FILE_EXECUTE).is_err() {
            return Err("Файл уже ограничен в Windows. V.E.R.A. не изменяла права.".into());
        }
        Ok(())
    }

    pub fn restrict(&self) -> Result<(), String> {
        let before = self.permissions()?;
        if before.blocked()? {
            return Err(CHANGED.into());
        }
        let mut updated = before.entries.clone();
        updated.insert(0, before.marker.clone());
        before.write(self.file.as_raw_handle(), &updated)?;
        self.check()
    }

    pub fn release(&self) -> Result<(), String> {
        let before = self.permissions()?;
        if !before.blocked()? {
            return Err(NOT_BLOCKED.into());
        }
        before.write(self.file.as_raw_handle(), &before.entries[1..])?;
        if self.permissions()?.blocked()? {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    // Never leave the file executable for the duration of the window grant.
    // Restore the deny immediately, including when CreateProcess fails.
    pub fn start_once(&self) -> Result<(), String> {
        require_standard_token()?;
        self.check()?;
        self.release()?;
        let launched = std::process::Command::new(&self.path)
            .current_dir(Path::new(&self.path).parent().unwrap())
            .spawn();
        self.restrict()
            .map_err(|_| "Не удалось вернуть запрет Windows. Проверьте права файла немедленно.")?;
        launched.map_err(|_| "Windows не запустила приложение. Запрет восстановлен.")?;
        Ok(())
    }
}
