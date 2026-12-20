//! Win32 adapter for the taskbar reserve controller: hidden placeholder icons
//! owned by the existing monitor control window, and crash-safe, narrowly
//! scoped `IsPromoted` edits under Explorer's notification icon settings.
//!
//! The shell path runs for ordinary non-test launches when the user turns the
//! setting on, and for the legacy explicit isolated verification entry (test
//! identity, test data root, disposable machine and opt-in environment).
//! `--test`/`--fixture` processes and test identities without that legacy
//! entry never construct the adapter or write the shell.

use super::{Edit, Live, Promoted, Shell, SlotId, slot_guid};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE,
    HLOCAL, HWND, LocalFree, WAIT_ABANDONED, WAIT_OBJECT_0, WIN32_ERROR,
};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
    DeleteObject,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_SAM_FLAGS,
    REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegDeleteValueW, RegEnumKeyExW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW,
};
use windows::Win32::System::Threading::{
    CreateMutexExW, GetCurrentProcess, MUTEX_MODIFY_STATE, OpenProcessToken, ReleaseMutex,
    SYNCHRONIZATION_SYNCHRONIZE, WaitForSingleObject,
};
use windows::Win32::UI::Shell::{
    NIF_GUID, NIF_ICON, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, NOTIFYICONIDENTIFIER,
    Shell_NotifyIconGetRect,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateIconIndirect, DestroyIcon, HICON, ICONINFO, IsWindow,
};
use windows::core::{BOOL, GUID, PCWSTR, PWSTR};

const SETTINGS_PATH: &str = r"Control Panel\NotifyIconSettings";
const RECORD_VERSION: u8 = 1;
const KEY_WAIT: Duration = Duration::from_millis(800);
const KEY_POLL: Duration = Duration::from_millis(40);

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

fn verification_allowed(
    identifier: &str,
    flag: Option<&OsStr>,
    data_root: Option<&OsStr>,
    disposable: bool,
) -> bool {
    disposable
        && identifier.starts_with("dev.argus.taskmanager.test.")
        && flag.is_some_and(|value| value == "1")
        && data_root.is_some_and(|value| !value.is_empty())
}

fn test_identifier(identifier: &str) -> bool {
    identifier == "dev.argus.taskmanager.test"
        || identifier.starts_with("dev.argus.taskmanager.test.")
}

fn adapter_gate_allowed(
    identifier: &str,
    flag: Option<&OsStr>,
    data_root: Option<&OsStr>,
    disposable: bool,
    test_process: bool,
) -> bool {
    !test_process
        && (!test_identifier(identifier)
            || verification_allowed(identifier, flag, data_root, disposable))
}

fn is_test_process() -> bool {
    std::env::args().any(|arg| arg == "--test" || arg == "--fixture")
}

fn record_dir(identifier: &str) -> Option<PathBuf> {
    let flag = std::env::var_os("ARGUS_TEST_TRAY_RESERVE");
    let data_root = std::env::var_os("ARGUS_TEST_DATA_ROOT");
    let disposable = std::env::var_os("ARGUS_DISPOSABLE_MACHINE").is_some_and(|value| value == "1");
    let test_process = is_test_process();
    if !adapter_gate_allowed(
        identifier,
        flag.as_deref(),
        data_root.as_deref(),
        disposable,
        test_process,
    ) {
        return None;
    }
    crate::native_runtime::Paths::new(identifier.to_owned())
        .app_local_data_dir()
        .ok()
        .map(|root| root.join("taskbar-reserve"))
}

/// Ordinary non-test launches may use the adapter when the user turns the
/// setting on; test identities still need the legacy explicit verification
/// opt-in, and `--test`/`--fixture` processes never construct it.
pub(super) fn adapter(identifier: &str, control: HWND, live: Live) -> Option<Win32Shell> {
    let record_dir = record_dir(identifier)?;
    let executable = std::env::current_exe().ok()?;
    if control.0.is_null() {
        return None;
    }
    let lock = acquire_user_lock();
    Some(Win32Shell::new(
        identifier.to_owned(),
        executable,
        control,
        record_dir,
        lock,
        live,
    ))
}

/// Cleanup and recovery use the same gate as the adapter, so an ordinary
/// launch restores confirmed leftover records even before any monitor starts.
pub(super) fn cleanup_allowed(identifier: &str) -> bool {
    record_dir(identifier).is_some()
}

pub(super) fn cleanup(identifier: &str) -> bool {
    let Some(record_dir) = record_dir(identifier) else {
        return false;
    };
    let Ok(executable) = std::env::current_exe() else {
        return false;
    };
    // A just-closed monitor or recovery thread may hold the user lock for a
    // moment; wait boundedly in this background cleanup instead of dropping it.
    let deadline = Instant::now() + Duration::from_millis(1000);
    let lock = loop {
        if let Some(lock) = acquire_user_lock() {
            break lock;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let store = Store::new(identifier.to_owned(), executable, record_dir);
    let recovered = store.recover().is_ok();
    drop(lock);
    if !recovered {
        argus_core::diagnostics::warn("taskbar reserve recovery", "failed; records kept");
    }
    recovered
}

/// One experiment on the same user's shell at a time, across identities and
/// worker threads; a busy lock refuses to touch slots rather than waiting on
/// the UI thread.
struct SessionLock {
    handle: HANDLE,
}

impl Drop for SessionLock {
    fn drop(&mut self) {
        unsafe {
            let _ = ReleaseMutex(self.handle);
            let _ = CloseHandle(self.handle);
        }
    }
}

fn user_sid() -> Option<String> {
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.ok()?;
    let result = (|| {
        let mut needed = 0u32;
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
        if needed == 0 || needed as usize > 65536 {
            return None;
        }
        let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(buffer.as_mut_ptr().cast()),
                needed,
                &mut needed,
            )
        }
        .ok()?;
        let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
        if user.User.Sid.is_invalid() {
            return None;
        }
        let mut text = PWSTR::null();
        unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) }.ok()?;
        let result = unsafe { text.to_string() }.ok();
        if !text.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(text.0.cast())));
            }
        }
        result
    })();
    unsafe {
        let _ = CloseHandle(token);
    }
    result
}

fn acquire_named_lock(name: &str) -> Option<SessionLock> {
    let wide_name = wide(name);
    let handle = unsafe {
        CreateMutexExW(
            None,
            PCWSTR(wide_name.as_ptr()),
            Default::default(),
            (MUTEX_MODIFY_STATE | SYNCHRONIZATION_SYNCHRONIZE).0,
        )
    }
    .ok()?;
    match unsafe { WaitForSingleObject(handle, 0) } {
        WAIT_OBJECT_0 | WAIT_ABANDONED => Some(SessionLock { handle }),
        _ => {
            unsafe {
                let _ = CloseHandle(handle);
            }
            None
        }
    }
}

fn acquire_user_lock() -> Option<SessionLock> {
    let sid = user_sid()?;
    acquire_named_lock(&format!(r"Local\Argus.TaskbarReserve.{sid}"))
}

/// One recoverable edit, written before `IsPromoted` changes and kept until
/// the original value is restored or an external change makes it obsolete.
#[derive(Serialize, Deserialize)]
struct Record {
    version: u8,
    identifier: String,
    slot: SlotId,
    guid: String,
    executable: String,
    before: Option<u32>,
    wrote: u32,
    /// Only a confirmed record is proof this process wrote `IsPromoted`;
    /// a planned record left by a crash must not revert a same-value write.
    #[serde(default)]
    confirmed: bool,
}

fn record_path(dir: &Path, slot: SlotId) -> PathBuf {
    dir.join(format!("slot-{slot}.json"))
}

fn store_record(dir: &Path, record: &Record, replace: bool) -> Result<(), ()> {
    std::fs::create_dir_all(dir).map_err(|_| ())?;
    let path = record_path(dir, record.slot);
    if !replace && path.exists() {
        return Err(());
    }
    let bytes = serde_json::to_vec(record).map_err(|_| ())?;
    let temp = dir.join(format!("slot-{}.json.tmp", record.slot));
    {
        use std::io::Write;
        let mut file = std::fs::File::create(&temp).map_err(|_| ())?;
        file.write_all(&bytes).map_err(|_| ())?;
        file.sync_all().map_err(|_| ())?;
    }
    let temp_wide = wide(&temp.to_string_lossy());
    let path_wide = wide(&path.to_string_lossy());
    let flags = if replace {
        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
    } else {
        MOVEFILE_WRITE_THROUGH
    };
    let moved = unsafe {
        MoveFileExW(
            PCWSTR(temp_wide.as_ptr()),
            PCWSTR(path_wide.as_ptr()),
            flags,
        )
    };
    if moved.is_err() {
        let _ = std::fs::remove_file(&temp);
        return Err(());
    }
    Ok(())
}

fn save_record(dir: &Path, record: &Record) -> Result<(), ()> {
    store_record(dir, record, false)
}

fn confirm_record(dir: &Path, record: &Record) -> Result<(), ()> {
    #[cfg(test)]
    if FAIL_CONFIRM.with(|fail| fail.replace(false)) {
        return Err(());
    }
    store_record(dir, record, true)
}

fn clear_record(dir: &Path, slot: SlotId) -> Result<(), ()> {
    match std::fs::remove_file(record_path(dir, slot)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(()),
    }
}

fn guid_text(guid: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7]
    )
}

fn parse_guid_text(text: &str) -> Option<GUID> {
    let trimmed = text.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    let with_braces = trimmed.strip_prefix('{').unwrap_or(trimmed);
    let trimmed = with_braces.strip_suffix('}').unwrap_or(with_braces);
    let mut digits = String::with_capacity(32);
    for c in trimmed.chars() {
        if c == '-' {
            continue;
        }
        if !c.is_ascii_hexdigit() || digits.len() == 32 {
            return None;
        }
        digits.push(c);
    }
    if digits.len() != 32 {
        return None;
    }
    u128::from_str_radix(&digits, 16).ok().map(GUID::from_u128)
}

fn normalize_path(path: &str) -> String {
    let mut normalized: String = path
        .trim_matches('\0')
        .chars()
        .map(|c| match c {
            '/' => '\\',
            c => c.to_ascii_lowercase(),
        })
        .collect();
    if let Some(rest) = normalized.strip_prefix(r"\\?\unc\") {
        normalized = format!(r"\\{rest}");
    } else if let Some(rest) = normalized.strip_prefix(r"\\?\") {
        normalized = rest.to_owned();
    }
    normalized
}

fn known_folder(id: &GUID) -> Option<PathBuf> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{KF_FLAG_DONT_VERIFY, SHGetKnownFolderPath};
    let raw = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, None) }.ok()?;
    let path = unsafe { raw.to_string() }.ok();
    unsafe { CoTaskMemFree(Some(raw.0.cast())) };
    path.map(PathBuf::from)
}

/// Validates a concrete absolute executable path before lexical comparison.
/// Relative or root-only inputs and `.` / `..` spellings are not reliable
/// identities and stay unconfirmable instead.
fn absolute_executable_path(path: &Path) -> Result<String, ()> {
    if !path.is_absolute()
        || path.file_name().is_none_or(|name| name.is_empty())
        || path
            .components()
            .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return Err(());
    }
    let raw = path.to_string_lossy();
    if raw.ends_with('\\')
        || raw.ends_with('/')
        || raw
            .split(['\\', '/'])
            .any(|part| part == "." || part == "..")
    {
        return Err(());
    }
    Ok(normalize_path(&raw))
}

/// Normalizes an executable path, resolving the shell's `{KnownFolder
/// GUID}\...` aliases without touching the filesystem.
fn normalize_executable_path(path: &str) -> Result<String, ()> {
    let path = path.trim_matches('\0');
    let Some(inner) = path.strip_prefix('{') else {
        return absolute_executable_path(Path::new(path));
    };
    let Some((id, rest)) = inner.split_once('}') else {
        return Err(());
    };
    let folder = parse_guid_text(id).ok_or(())?;
    let relative = rest
        .strip_prefix('\\')
        .or_else(|| rest.strip_prefix('/'))
        .ok_or(())?;
    let relative_path = Path::new(relative);
    if relative.is_empty()
        || relative
            .split(['\\', '/'])
            .any(|part| part.is_empty() || part == "." || part == "..")
        || !relative_path
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(());
    }
    let base = known_folder(&folder).ok_or(())?;
    absolute_executable_path(&base.join(relative_path))
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

#[cfg(test)]
thread_local! {
    static FAIL_OPEN: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
    static FAIL_CONFIRM: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_ROLLBACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn open_key(path: &str, access: REG_SAM_FLAGS) -> Result<Key, WIN32_ERROR> {
    #[cfg(test)]
    if FAIL_OPEN.with(|fail| fail.borrow().as_deref() == Some(path)) {
        return Err(windows::Win32::Foundation::ERROR_ACCESS_DENIED);
    }
    let wide_path = wide(path);
    let mut key = HKEY::default();
    let result = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(wide_path.as_ptr()),
            None,
            access,
            &mut key,
        )
    };
    (result == ERROR_SUCCESS).then_some(Key(key)).ok_or(result)
}

fn enum_subkeys(key: HKEY) -> Result<Vec<String>, ()> {
    let mut names = Vec::new();
    let mut index = 0u32;
    loop {
        let mut buffer = [0u16; 512];
        let mut length = buffer.len() as u32;
        let result = unsafe {
            RegEnumKeyExW(
                key,
                index,
                Some(PWSTR(buffer.as_mut_ptr())),
                &mut length,
                None,
                None,
                None,
                None,
            )
        };
        if result == ERROR_NO_MORE_ITEMS {
            return Ok(names);
        }
        if result != ERROR_SUCCESS {
            return Err(());
        }
        names.push(String::from_utf16_lossy(&buffer[..length as usize]));
        index += 1;
    }
}

fn read_string_value(key: HKEY, name: &str) -> Result<Option<String>, ()> {
    let wide_name = wide(name);
    let mut kind = REG_VALUE_TYPE::default();
    let mut size = 0u32;
    let result = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut kind),
            None,
            Some(&mut size),
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if result != ERROR_SUCCESS
        || (kind != REG_SZ && kind != REG_EXPAND_SZ)
        || !size.is_multiple_of(2)
    {
        return Err(());
    }
    let mut buffer = vec![0u16; (size as usize).div_ceil(2).max(1)];
    let mut copied = size;
    let result = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut kind),
            Some(buffer.as_mut_ptr().cast()),
            Some(&mut copied),
        )
    };
    if result == ERROR_MORE_DATA {
        return Err(());
    }
    if result != ERROR_SUCCESS
        || (kind != REG_SZ && kind != REG_EXPAND_SZ)
        || !copied.is_multiple_of(2)
        || copied > size
        || copied as usize > buffer.len() * 2
    {
        return Err(());
    }
    let length = copied as usize / 2;
    let slice = &buffer[..length];
    let end = slice
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(slice.len());
    String::from_utf16(&slice[..end]).map(Some).map_err(|_| ())
}

fn read_dword_value(key: HKEY, name: &str) -> Result<Option<u32>, ()> {
    let wide_name = wide(name);
    let mut kind = REG_VALUE_TYPE::default();
    let mut data = 0u32;
    let mut size = size_of::<u32>() as u32;
    let result = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut kind),
            Some((&raw mut data).cast()),
            Some(&mut size),
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if result != ERROR_SUCCESS || kind != REG_DWORD || size != size_of::<u32>() as u32 {
        return Err(());
    }
    Ok(Some(data))
}

fn find_unique_key(
    settings_path: &str,
    guid: GUID,
    executable: &Path,
) -> Result<Option<String>, ()> {
    let root = match open_key(settings_path, KEY_READ) {
        Ok(key) => key,
        Err(error) if error == ERROR_FILE_NOT_FOUND => return Ok(None),
        Err(_) => return Err(()),
    };
    let names = enum_subkeys(root.0)?;
    let wanted_exe = normalize_executable_path(&executable.to_string_lossy())?;
    let mut found = None;
    for name in names {
        let path = format!("{settings_path}\\{name}");
        // A subkey that cannot be opened or whose identity cannot be read
        // might be ours: never treat it as absent.
        let subkey = open_key(&path, KEY_READ).map_err(|_| ())?;
        let Some(icon_guid) = read_string_value(subkey.0, "IconGuid")? else {
            // Legacy entries have no IconGuid: only a reliable path resolving
            // to a different program rules them out safely.
            let executable_path = read_string_value(subkey.0, "ExecutablePath")?.ok_or(())?;
            if normalize_executable_path(&executable_path)? != wanted_exe {
                continue;
            }
            return Err(());
        };
        if parse_guid_text(&icon_guid).ok_or(())? != guid {
            continue;
        }
        let executable_path = read_string_value(subkey.0, "ExecutablePath")?.ok_or(())?;
        if normalize_executable_path(&executable_path)? != wanted_exe {
            continue;
        }
        if found.is_some() {
            return Err(());
        }
        found = Some(name);
    }
    Ok(found)
}

fn read_handle_promoted(key: HKEY) -> Result<Promoted, ()> {
    Ok(match read_dword_value(key, "IsPromoted")? {
        Some(value) => Promoted::Value(value),
        None => Promoted::Missing,
    })
}

fn set_handle_promoted(key: HKEY, value: Promoted) -> Result<(), ()> {
    let name = wide("IsPromoted");
    match value {
        Promoted::Missing => {
            let result = unsafe { RegDeleteValueW(key, PCWSTR(name.as_ptr())) };
            if result != ERROR_SUCCESS && result != ERROR_FILE_NOT_FOUND {
                return Err(());
            }
        }
        Promoted::Value(value) => {
            let bytes = value.to_le_bytes();
            let result = unsafe {
                RegSetValueExW(key, PCWSTR(name.as_ptr()), None, REG_DWORD, Some(&bytes))
            };
            if result != ERROR_SUCCESS {
                return Err(());
            }
        }
    }
    Ok(())
}

fn key_matches(key: HKEY, guid: GUID, wanted_exe: &str) -> Result<(), ()> {
    let icon_guid = read_string_value(key, "IconGuid")?.ok_or(())?;
    if parse_guid_text(&icon_guid).ok_or(())? != guid {
        return Err(());
    }
    let executable_path = read_string_value(key, "ExecutablePath")?.ok_or(())?;
    if normalize_executable_path(&executable_path)? != wanted_exe {
        return Err(());
    }
    Ok(())
}

/// Registry side of the adapter: one dedicated GUID slot identified by its
/// full GUID and executable path, with an atomic recovery record around every
/// write. It never deletes Explorer's subkey or touches another icon.
struct Store {
    identifier: String,
    executable: PathBuf,
    settings_path: String,
    record_dir: PathBuf,
    /// Slots whose promotion this process verified on the registry even when
    /// persisting the confirmed recovery record failed and rollback failed.
    /// Only the same process may use this to retry restoring the verified
    /// write; after a crash the unconfirmed record stays conservative.
    known_writes: RefCell<BTreeSet<SlotId>>,
}

impl Store {
    fn new(identifier: String, executable: PathBuf, record_dir: PathBuf) -> Self {
        Self {
            identifier,
            executable,
            settings_path: SETTINGS_PATH.to_owned(),
            record_dir,
            known_writes: RefCell::new(BTreeSet::new()),
        }
    }

    fn known_write(&self, slot: SlotId) -> bool {
        self.known_writes.borrow().contains(&slot)
    }

    fn set_known_write(&self, slot: SlotId, value: bool) {
        if value {
            self.known_writes.borrow_mut().insert(slot);
        } else {
            self.known_writes.borrow_mut().remove(&slot);
        }
    }

    fn guid(&self, slot: SlotId) -> Result<GUID, ()> {
        Ok(slot_guid(&self.identifier, &self.executable, slot))
    }

    fn find_key(&self, slot: SlotId) -> Result<Option<String>, ()> {
        find_unique_key(&self.settings_path, self.guid(slot)?, &self.executable)
    }

    fn open_matching(
        &self,
        slot: SlotId,
        key_name: &str,
        access: REG_SAM_FLAGS,
    ) -> Result<Key, ()> {
        let key =
            open_key(&format!("{}\\{}", self.settings_path, key_name), access).map_err(|_| ())?;
        let guid = self.guid(slot)?;
        let wanted = normalize_executable_path(&self.executable.to_string_lossy())?;
        key_matches(key.0, guid, &wanted)?;
        Ok(key)
    }

    /// Waits boundedly for Explorer's settings keys for all slots in one
    /// batch, sharing a single deadline; `allowed` is checked between polls
    /// so closing or switching the setting off cancels quickly.
    fn wait_keys_checked(&self, slots: &[SlotId], allowed: &dyn Fn() -> bool) -> Result<(), ()> {
        let deadline = Instant::now() + KEY_WAIT;
        let mut pending = slots.to_vec();
        loop {
            if !allowed() {
                return Err(());
            }
            let mut waiting = Vec::with_capacity(pending.len());
            for slot in pending {
                if self.find_key(slot)?.is_none() {
                    waiting.push(slot);
                }
            }
            if waiting.is_empty() {
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(());
            }
            let wait = KEY_POLL.min(deadline.saturating_duration_since(now));
            std::thread::sleep(wait);
            pending = waiting;
        }
    }

    fn load_record(&self, slot: SlotId) -> Result<Record, ()> {
        let bytes = std::fs::read(record_path(&self.record_dir, slot)).map_err(|_| ())?;
        let record: Record = serde_json::from_slice(&bytes).map_err(|_| ())?;
        if record.version != RECORD_VERSION
            || record.identifier != self.identifier
            || record.slot != slot
            || record.executable.is_empty()
        {
            return Err(());
        }
        let guid = parse_guid_text(&record.guid).ok_or(())?;
        if guid != self.guid(slot)?
            || normalize_path(&record.executable)
                != normalize_path(&self.executable.to_string_lossy())
        {
            return Err(());
        }
        let before = record
            .before
            .map(Promoted::Value)
            .unwrap_or(Promoted::Missing);
        if before == Promoted::Value(record.wrote) {
            return Err(());
        }
        Ok(record)
    }

    fn promoted(&self, slot: SlotId) -> Result<Promoted, ()> {
        match self.find_key(slot)? {
            Some(key) => {
                let opened = self.open_matching(slot, &key, KEY_READ)?;
                read_handle_promoted(opened.0)
            }
            None => Ok(Promoted::Missing),
        }
    }

    fn save_recovery(&self, slot: SlotId, edit: Edit) -> Result<(), ()> {
        let guid = self.guid(slot)?;
        let before = match edit.before {
            Promoted::Missing => None,
            Promoted::Value(value) => Some(value),
        };
        if before == Some(edit.wrote) || edit.wrote != 1 {
            return Err(());
        }
        save_record(
            &self.record_dir,
            &Record {
                version: RECORD_VERSION,
                identifier: self.identifier.clone(),
                slot,
                guid: guid_text(&guid),
                executable: self.executable.to_string_lossy().into_owned(),
                before,
                wrote: edit.wrote,
                confirmed: false,
            },
        )
    }

    #[cfg(test)]
    fn set_promoted(&self, slot: SlotId, value: Promoted) -> Result<(), ()> {
        self.set_promoted_checked(slot, value, &|| true)
    }

    fn set_promoted_checked(
        &self,
        slot: SlotId,
        value: Promoted,
        allowed: &dyn Fn() -> bool,
    ) -> Result<(), ()> {
        let record = self.load_record(slot)?;
        let before = record
            .before
            .map(Promoted::Value)
            .unwrap_or(Promoted::Missing);
        let wrote = Promoted::Value(record.wrote);
        if value == wrote {
            if record.confirmed || !allowed() {
                return Err(());
            }
            // The batch key wait already established the key in one shared
            // bounded wait; this reuses it instead of opening a fresh 800 ms
            // deadline per promotion.
            let key_name = self.find_key(slot)?.ok_or(())?;
            let key = self.open_matching(slot, &key_name, KEY_READ | KEY_SET_VALUE)?;
            // Re-check the value on the same opened key handle that will be
            // written; an external edit or identity replacement wins.
            let current = read_handle_promoted(key.0)?;
            if current != before {
                return Err(());
            }
            if !allowed() {
                return Err(());
            }
            set_handle_promoted(key.0, wrote)?;
            if read_handle_promoted(key.0)? != wrote {
                return Err(());
            }
            if confirm_record(
                &self.record_dir,
                &Record {
                    version: record.version,
                    identifier: record.identifier,
                    slot: record.slot,
                    guid: record.guid.clone(),
                    executable: record.executable.clone(),
                    before: record.before,
                    wrote: record.wrote,
                    confirmed: true,
                },
            )
            .is_err()
            {
                // Our write was verified on this already identity-checked key
                // handle. Roll back on the same key only after re-checking
                // its identity and value, and require a read-back.
                let guid_ok = self.guid(slot).ok();
                let wanted_ok = normalize_executable_path(&self.executable.to_string_lossy()).ok();
                let verified = matches!(
                    (guid_ok, wanted_ok),
                    (Some(guid), Some(wanted))
                        if key_matches(key.0, guid, &wanted).is_ok()
                            && read_handle_promoted(key.0) == Ok(wrote)
                );
                let rollback = verified && {
                    #[cfg(test)]
                    let allowed = !FAIL_ROLLBACK.with(|fail| fail.replace(false));
                    #[cfg(not(test))]
                    let allowed = true;
                    allowed
                        && set_handle_promoted(key.0, before).is_ok()
                        && read_handle_promoted(key.0) == Ok(before)
                };
                if rollback {
                    let _ = clear_record(&self.record_dir, slot);
                } else {
                    // Keep the process-local proof of our verified write so
                    // bounded cleanup can retry restoring the same verified
                    // key. A crash loses this memory and leaves the
                    // unconfirmed record conservative.
                    self.set_known_write(slot, true);
                }
                return Err(());
            }
            Ok(())
        } else if value == before {
            // Restore only a confirmed write or a write this same process
            // verified even though persisting its confirmation failed.
            if !record.confirmed && !self.known_write(slot) {
                return Ok(());
            }
            let Some(key_name) = self.find_key(slot)? else {
                self.set_known_write(slot, false);
                return Ok(());
            };
            let key = self.open_matching(slot, &key_name, KEY_READ | KEY_SET_VALUE)?;
            if read_handle_promoted(key.0)? != wrote {
                // An external change or an already-restored value wins.
                self.set_known_write(slot, false);
                return Ok(());
            }
            set_handle_promoted(key.0, before)?;
            if read_handle_promoted(key.0)? != before {
                return Err(());
            }
            self.set_known_write(slot, false);
            Ok(())
        } else {
            Err(())
        }
    }

    fn clear_recovery(&self, slot: SlotId) -> Result<(), ()> {
        clear_record(&self.record_dir, slot)?;
        self.set_known_write(slot, false);
        Ok(())
    }

    fn recover(&self) -> Result<(), ()> {
        let entries = match std::fs::read_dir(&self.record_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(()),
        };
        let mut records = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|_| ())?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("slot-") || !name.ends_with(".json") {
                continue;
            }
            let bytes = std::fs::read(entry.path()).map_err(|_| ())?;
            let record: Record = serde_json::from_slice(&bytes).map_err(|_| ())?;
            if record.version != RECORD_VERSION
                || record.identifier != self.identifier
                || record.executable.is_empty()
                || name != format!("slot-{}.json", record.slot)
            {
                return Err(());
            }
            let guid = parse_guid_text(&record.guid).ok_or(())?;
            let expected = slot_guid(&self.identifier, Path::new(&record.executable), record.slot);
            if guid != expected {
                return Err(());
            }
            let before = record
                .before
                .map(Promoted::Value)
                .unwrap_or(Promoted::Missing);
            if before == Promoted::Value(record.wrote) {
                return Err(());
            }
            records.push((entry.path(), record, guid));
        }
        records.sort_by_key(|(_, record, _)| record.slot);
        let total = records.len();
        for (path, record, guid) in records {
            if !record.confirmed {
                // The record itself was validated above; without a confirmed
                // write there is no safe registry restore, so discard it
                // without enumerating Explorer's notification settings.
                std::fs::remove_file(&path).map_err(|_| ())?;
                continue;
            }
            let before = record
                .before
                .map(Promoted::Value)
                .unwrap_or(Promoted::Missing);
            let found = find_unique_key(&self.settings_path, guid, Path::new(&record.executable))?;
            if let Some(key_name) = found {
                let wanted = normalize_executable_path(&record.executable)?;
                let key = open_key(
                    &format!("{}\\{}", self.settings_path, key_name),
                    KEY_READ | KEY_SET_VALUE,
                )
                .map_err(|_| ())?;
                key_matches(key.0, guid, &wanted)?;
                let current = read_handle_promoted(key.0)?;
                let edit = Edit {
                    before,
                    wrote: record.wrote,
                };
                match super::undo(&edit, current) {
                    super::Undo::Keep => {}
                    super::Undo::Delete => {
                        set_handle_promoted(key.0, Promoted::Missing)?;
                        if read_handle_promoted(key.0)? != Promoted::Missing {
                            return Err(());
                        }
                    }
                    super::Undo::Set(value) => {
                        set_handle_promoted(key.0, Promoted::Value(value))?;
                        if read_handle_promoted(key.0)? != Promoted::Value(value) {
                            return Err(());
                        }
                    }
                }
            }
            std::fs::remove_file(&path).map_err(|_| ())?;
        }
        if total > 0 {
            log::info!(target: "argus_taskbar", "taskbar reserve: recovery ok records={total}");
        }
        Ok(())
    }
}

fn blank_icon() -> Option<HICON> {
    unsafe {
        let size = 32i32;
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: size,
                biHeight: -size,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits = std::ptr::null_mut();
        let color = CreateDIBSection(None, &info, DIB_RGB_COLORS, &mut bits, None, 0).ok()?;
        if bits.is_null() {
            let _ = DeleteObject(color.into());
            return None;
        }
        std::ptr::write_bytes(bits.cast::<u8>(), 0, (size * size * 4) as usize);
        let stride = ((size + 15) / 16) * 2;
        let mask_bits = vec![0xFFu8; stride as usize * size as usize];
        let mask = CreateBitmap(size, size, 1, 1, Some(mask_bits.as_ptr().cast()));
        let icon = CreateIconIndirect(&ICONINFO {
            fIcon: BOOL(1),
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask,
            hbmColor: color,
        })
        .ok();
        let _ = DeleteObject(mask.into());
        let _ = DeleteObject(color.into());
        icon
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemoveOutcome {
    /// `NIM_DELETE` was accepted.
    Removed,
    /// The owning control window is gone, so its notification icons are gone
    /// with it and tracking can end without blocking a new host.
    HostLost,
    /// `NIM_DELETE` failed and `GetRect` still finds the icon.
    StillPresent,
    /// `NIM_DELETE` failed and `GetRect` has no geometry: not proof of removal.
    Unconfirmed,
}

impl RemoveOutcome {
    fn cleared(self) -> bool {
        matches!(self, Self::Removed | Self::HostLost)
    }
}

fn classify_remove(window_alive: bool, delete_ok: bool, rect: Option<[i32; 4]>) -> RemoveOutcome {
    if !window_alive {
        return RemoveOutcome::HostLost;
    }
    if delete_ok {
        return RemoveOutcome::Removed;
    }
    if rect.is_some() {
        RemoveOutcome::StillPresent
    } else {
        RemoveOutcome::Unconfirmed
    }
}

struct ReaddOutcome {
    result: Result<(), ()>,
    deleted: bool,
    added: bool,
}

/// Sequence the promotion re-add with the gate checked before the delete,
/// after the delete and after the add, so cancellation between DELETE and ADD
/// never mounts a stale icon. The call results are reported so a confirmed
/// delete can be remembered even when the re-add is cancelled.
fn run_readd(
    allowed: &dyn Fn() -> bool,
    delete: impl FnOnce() -> bool,
    add: impl FnOnce() -> bool,
) -> ReaddOutcome {
    let mut outcome = ReaddOutcome {
        result: Err(()),
        deleted: false,
        added: false,
    };
    if !allowed() {
        return outcome;
    }
    outcome.deleted = delete();
    if !allowed() {
        return outcome;
    }
    outcome.added = add();
    if outcome.added && allowed() {
        outcome.result = Ok(());
    }
    outcome
}

/// Real shell seam: placeholders are owned by the monitor's existing control
/// window, so Explorer removal and thread shutdown use the normal path.
pub(super) struct Win32Shell {
    store: Store,
    hwnd: HWND,
    icon: Option<HICON>,
    lock: Mutex<Option<SessionLock>>,
    gate: Live,
    /// Slots whose notification icon was already confirmed removed (for
    /// example a successful DELETE before a cancelled re-add) or whose owner
    /// window is gone; cleanup can stop tracking them without GetRect guesses.
    absent: RefCell<BTreeSet<SlotId>>,
}

impl Win32Shell {
    fn new(
        identifier: String,
        executable: PathBuf,
        control: HWND,
        record_dir: PathBuf,
        lock: Option<SessionLock>,
        gate: Live,
    ) -> Self {
        Self {
            store: Store::new(identifier, executable, record_dir),
            hwnd: control,
            icon: None,
            lock: Mutex::new(lock),
            gate,
            absent: RefCell::new(BTreeSet::new()),
        }
    }

    fn is_absent(&self, slot: SlotId) -> bool {
        self.absent.borrow().contains(&slot)
    }

    fn set_absent(&self, slot: SlotId, value: bool) {
        if value {
            self.absent.borrow_mut().insert(slot);
        } else {
            self.absent.borrow_mut().remove(&slot);
        }
    }

    fn ensure_lock(&self) -> bool {
        let mut lock = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if lock.is_none() {
            *lock = acquire_user_lock();
        }
        lock.is_some()
    }

    fn window_ok(&self) -> bool {
        !self.hwnd.0.is_null() && unsafe { IsWindow(Some(self.hwnd)) }.as_bool()
    }

    fn live(&self) -> bool {
        self.window_ok() && (self.gate)()
    }

    fn icon(&mut self) -> Option<HICON> {
        if self.icon.is_none() {
            self.icon = blank_icon();
        }
        self.icon
    }

    fn data(&mut self, slot: SlotId) -> Option<NOTIFYICONDATAW> {
        let guid = self.store.guid(slot).ok()?;
        let icon = self.icon()?;
        Some(NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: 0,
            uFlags: NIF_GUID | NIF_ICON,
            guidItem: guid,
            hIcon: icon,
            ..Default::default()
        })
    }

    fn notify(
        &mut self,
        message: windows::Win32::UI::Shell::NOTIFY_ICON_MESSAGE,
        slot: SlotId,
    ) -> bool {
        let Some(data) = self.data(slot) else {
            return false;
        };
        crate::shell::notify_icon(message, &data)
    }

    fn readd(&mut self, slot: SlotId) -> Result<(), ()> {
        let Some(data) = self.data(slot) else {
            return Err(());
        };
        let window = self.hwnd;
        let gate = self.gate.clone();
        let live =
            || !window.0.is_null() && unsafe { IsWindow(Some(window)) }.as_bool() && (gate)();
        let outcome = run_readd(
            &live,
            || crate::shell::notify_icon(NIM_DELETE, &data),
            || crate::shell::notify_icon(NIM_ADD, &data),
        );
        if outcome.deleted {
            self.set_absent(slot, true);
        }
        if outcome.added {
            self.set_absent(slot, false);
        }
        outcome.result
    }
}

impl Drop for Win32Shell {
    fn drop(&mut self) {
        if let Some(icon) = self.icon.take() {
            let _ = unsafe { DestroyIcon(icon) };
        }
    }
}

impl Shell for Win32Shell {
    #[cfg(test)]
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    #[cfg(test)]
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
    fn available(&self) -> bool {
        self.ensure_lock() && self.live()
    }
    fn recover(&mut self) -> Result<(), ()> {
        if !self.ensure_lock() {
            return Err(());
        }
        self.store.recover()
    }
    fn add(&mut self, slot: SlotId) -> Result<(), ()> {
        if !self.ensure_lock() || !self.live() {
            return Err(());
        }
        let Some(data) = self.data(slot) else {
            return Err(());
        };
        if !crate::shell::notify_icon(NIM_ADD, &data) {
            let _ = crate::shell::notify_icon(NIM_DELETE, &data);
            if !self.live() || !crate::shell::notify_icon(NIM_ADD, &data) {
                return Err(());
            }
        }
        self.set_absent(slot, false);
        Ok(())
    }
    fn wait_keys(&mut self, slots: &[SlotId]) -> Result<(), ()> {
        if !self.ensure_lock() || !self.window_ok() {
            return Err(());
        }
        let live = || self.live();
        self.store.wait_keys_checked(slots, &live)
    }
    fn remove(&mut self, slot: SlotId) -> Result<(), ()> {
        // A destroyed owner window takes its notification icons with it, and
        // a confirmed earlier delete already proved the icon absent: tracking
        // can end cleanly instead of blocking new work forever.
        if !self.window_ok() || self.is_absent(slot) {
            return Ok(());
        }
        if !self.ensure_lock() {
            return Err(());
        }
        let deleted = self.notify(NIM_DELETE, slot);
        if deleted {
            self.set_absent(slot, true);
        }
        let alive = self.window_ok();
        let rect = if deleted || !alive {
            None
        } else {
            self.rect(slot)
        };
        if classify_remove(alive, deleted, rect).cleared() {
            Ok(())
        } else {
            Err(())
        }
    }
    fn guid(&self, slot: SlotId) -> Option<GUID> {
        self.store.guid(slot).ok()
    }
    fn rect(&self, slot: SlotId) -> Option<[i32; 4]> {
        if !self.window_ok() {
            return None;
        }
        let guid = self.store.guid(slot).ok()?;
        let id = NOTIFYICONIDENTIFIER {
            cbSize: size_of::<NOTIFYICONIDENTIFIER>() as u32,
            hWnd: self.hwnd,
            uID: 0,
            guidItem: guid,
        };
        let rect = unsafe { Shell_NotifyIconGetRect(&id) }.ok()?;
        (rect.right > rect.left && rect.bottom > rect.top).then_some([
            rect.left,
            rect.top,
            rect.right,
            rect.bottom,
        ])
    }
    fn promoted(&mut self, slot: SlotId) -> Result<Promoted, ()> {
        if !self.ensure_lock() {
            return Err(());
        }
        self.store.promoted(slot)
    }
    fn save_recovery(&mut self, slot: SlotId, edit: Edit) -> Result<(), ()> {
        if !self.ensure_lock() {
            return Err(());
        }
        self.store.save_recovery(slot, edit)
    }
    fn set_promoted(&mut self, slot: SlotId, value: Promoted) -> Result<(), ()> {
        if !self.ensure_lock() {
            return Err(());
        }
        if value == Promoted::Value(1) {
            if !self.live() {
                return Err(());
            }
            let live = || self.live();
            self.store.set_promoted_checked(slot, value, &live)?;
            // The setting may have closed while the key was awaited or the
            // write went through: do not re-add the icon in that case.
            if !live() {
                return Err(());
            }
            self.readd(slot)?;
        } else {
            self.store.set_promoted_checked(slot, value, &|| true)?;
        }
        Ok(())
    }
    fn clear_recovery(&mut self, slot: SlotId) -> Result<(), ()> {
        if !self.ensure_lock() {
            return Err(());
        }
        self.store.clear_recovery(slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Registry::{KEY_ALL_ACCESS, RegCreateKeyExW, RegDeleteTreeW};

    struct TempRegistry {
        root: String,
    }

    impl TempRegistry {
        fn new(label: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let unique = format!(
                "{}-{}-{}",
                std::process::id(),
                label,
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            );
            let root = format!("ArgusTaskbarReserveTest-{unique}");
            let path = wide(&root);
            let mut key = HKEY::default();
            let result = unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(path.as_ptr()),
                    None,
                    PCWSTR::null(),
                    windows::Win32::System::Registry::REG_OPTION_NON_VOLATILE,
                    KEY_ALL_ACCESS,
                    None,
                    &mut key,
                    None,
                )
            };
            assert_eq!(result, ERROR_SUCCESS);
            unsafe {
                let _ = RegCloseKey(key);
            }
            Self { root }
        }

        fn add_key(
            &self,
            name: &str,
            guid: &str,
            executable: &str,
            promoted: Option<u32>,
            wrong_type: bool,
        ) {
            self.add_key_with(name, Some(guid), Some(executable), promoted, wrong_type);
        }

        fn add_key_with(
            &self,
            name: &str,
            guid: Option<&str>,
            executable: Option<&str>,
            promoted: Option<u32>,
            wrong_type: bool,
        ) {
            create_key_under(&self.root, name, guid, executable, promoted, wrong_type);
        }

        fn key_exists(&self, name: &str) -> bool {
            open_key(&format!(r"{}\{}", self.root, name), KEY_READ).is_ok()
        }

        fn promoted(&self, name: &str) -> Option<u32> {
            let key = open_key(&format!(r"{}\{}", self.root, name), KEY_READ).unwrap();
            read_dword_value(key.0, "IsPromoted").unwrap()
        }

        fn set_promoted(&self, name: &str, value: u32) {
            self.set_dword(name, "IsPromoted", value);
        }

        fn set_string(&self, name: &str, value_name: &str, value: &str) {
            let path = format!(r"{}\{}", self.root, name);
            let wide_path = wide(&path);
            let mut key = HKEY::default();
            assert_eq!(
                unsafe {
                    RegOpenKeyExW(
                        HKEY_CURRENT_USER,
                        PCWSTR(wide_path.as_ptr()),
                        None,
                        KEY_SET_VALUE,
                        &mut key,
                    )
                },
                ERROR_SUCCESS
            );
            let value_name = wide(value_name);
            let data = wide(value);
            let bytes =
                unsafe { std::slice::from_raw_parts(data.as_ptr().cast::<u8>(), data.len() * 2) };
            assert_eq!(
                unsafe {
                    RegSetValueExW(key, PCWSTR(value_name.as_ptr()), None, REG_SZ, Some(bytes))
                },
                ERROR_SUCCESS
            );
            unsafe {
                let _ = RegCloseKey(key);
            }
        }

        fn set_dword(&self, name: &str, value_name: &str, value: u32) {
            let path = format!(r"{}\{}", self.root, name);
            let wide_path = wide(&path);
            let mut key = HKEY::default();
            assert_eq!(
                unsafe {
                    RegOpenKeyExW(
                        HKEY_CURRENT_USER,
                        PCWSTR(wide_path.as_ptr()),
                        None,
                        KEY_SET_VALUE,
                        &mut key,
                    )
                },
                ERROR_SUCCESS
            );
            let value_name = wide(value_name);
            let bytes = value.to_le_bytes();
            assert_eq!(
                unsafe {
                    RegSetValueExW(
                        key,
                        PCWSTR(value_name.as_ptr()),
                        None,
                        REG_DWORD,
                        Some(&bytes),
                    )
                },
                ERROR_SUCCESS
            );
            unsafe {
                let _ = RegCloseKey(key);
            }
        }

        fn set_binary(&self, name: &str, value_name: &str, bytes: &[u8]) {
            let path = format!(r"{}\{}", self.root, name);
            let wide_path = wide(&path);
            let mut key = HKEY::default();
            assert_eq!(
                unsafe {
                    RegOpenKeyExW(
                        HKEY_CURRENT_USER,
                        PCWSTR(wide_path.as_ptr()),
                        None,
                        KEY_SET_VALUE,
                        &mut key,
                    )
                },
                ERROR_SUCCESS
            );
            let value_name = wide(value_name);
            assert_eq!(
                unsafe {
                    RegSetValueExW(
                        key,
                        PCWSTR(value_name.as_ptr()),
                        None,
                        windows::Win32::System::Registry::REG_BINARY,
                        Some(bytes),
                    )
                },
                ERROR_SUCCESS
            );
            unsafe {
                let _ = RegCloseKey(key);
            }
        }
    }

    impl Drop for TempRegistry {
        fn drop(&mut self) {
            let path = wide(&self.root);
            unsafe {
                let _ = RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(path.as_ptr()));
            }
        }
    }

    fn create_key_under(
        root: &str,
        name: &str,
        guid: Option<&str>,
        executable: Option<&str>,
        promoted: Option<u32>,
        wrong_type: bool,
    ) {
        let path = format!(r"{root}\{name}");
        let wide_path = wide(&path);
        let mut key = HKEY::default();
        let result = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(wide_path.as_ptr()),
                None,
                PCWSTR::null(),
                windows::Win32::System::Registry::REG_OPTION_NON_VOLATILE,
                KEY_ALL_ACCESS,
                None,
                &mut key,
                None,
            )
        };
        assert_eq!(result, ERROR_SUCCESS);
        let set_string = |value_name: &str, value: &str| {
            let name = wide(value_name);
            let data = wide(value);
            let bytes =
                unsafe { std::slice::from_raw_parts(data.as_ptr().cast::<u8>(), data.len() * 2) };
            let result =
                unsafe { RegSetValueExW(key, PCWSTR(name.as_ptr()), None, REG_SZ, Some(bytes)) };
            assert_eq!(result, ERROR_SUCCESS);
        };
        if let Some(guid) = guid {
            set_string("IconGuid", guid);
        }
        if let Some(executable) = executable {
            set_string("ExecutablePath", executable);
        }
        if let Some(value) = promoted {
            let name = wide("IsPromoted");
            let result = if wrong_type {
                let data = wide("one");
                let bytes = unsafe {
                    std::slice::from_raw_parts(data.as_ptr().cast::<u8>(), data.len() * 2)
                };
                unsafe { RegSetValueExW(key, PCWSTR(name.as_ptr()), None, REG_SZ, Some(bytes)) }
            } else {
                let bytes = value.to_le_bytes();
                unsafe { RegSetValueExW(key, PCWSTR(name.as_ptr()), None, REG_DWORD, Some(&bytes)) }
            };
            assert_eq!(result, ERROR_SUCCESS);
        }
        unsafe {
            let _ = RegCloseKey(key);
        }
    }

    fn temp_records(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "argus-reserve-{}-{}-{}",
            label,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_store(registry: &TempRegistry, dir: PathBuf) -> Store {
        let mut store = Store::new(
            "dev.argus.taskmanager.test.reserve".into(),
            PathBuf::from(r"C:\Program Files\Argus\argus.exe"),
            dir,
        );
        store.settings_path = registry.root.clone();
        store
    }

    #[test]
    fn verification_needs_test_identity_opt_in_data_root_and_disposable_machine() {
        let flag = Some(OsStr::new("1"));
        let root = Some(OsStr::new(r"C:\Temp\argus"));
        assert!(verification_allowed(
            "dev.argus.taskmanager.test.reserve",
            flag,
            root,
            true
        ));
        assert!(adapter_gate_allowed(
            "dev.argus.taskmanager.test.reserve",
            flag,
            root,
            true,
            false
        ));
        assert!(!adapter_gate_allowed(
            "dev.argus.taskmanager.test.reserve",
            flag,
            root,
            true,
            true
        ));
        assert!(!verification_allowed(
            "dev.argus.taskmanager.test.reserve",
            flag,
            root,
            false
        ));
        assert!(!verification_allowed(
            "dev.argus.taskmanager",
            flag,
            root,
            true
        ));
        assert!(!verification_allowed(
            "dev.argus.taskmanager.test.reserve",
            Some(OsStr::new("0")),
            root,
            true
        ));
        assert!(!verification_allowed(
            "dev.argus.taskmanager.test.reserve",
            flag,
            None,
            true
        ));
        assert!(!verification_allowed(
            "dev.argus.taskmanager.test.reserve",
            None,
            root,
            true
        ));
    }

    #[test]
    fn test_processes_never_pass_even_with_all_other_conditions() {
        let flag = Some(OsStr::new("1"));
        let root = Some(OsStr::new(r"C:\Temp\argus"));
        assert!(!adapter_gate_allowed(
            "dev.argus.taskmanager.test.reserve",
            flag,
            root,
            true,
            true
        ));
        assert!(!adapter_gate_allowed(
            "dev.argus.taskmanager",
            None,
            None,
            false,
            true
        ));
    }

    #[test]
    fn ordinary_launches_pass_without_experiment_variables_and_test_identities_stay_gated() {
        let flag = Some(OsStr::new("1"));
        let root = Some(OsStr::new(r"C:\Temp\argus"));
        // A normal release or development identity uses the adapter without
        // any experiment variables once its setting is enabled.
        for identifier in [
            "dev.argus.taskmanager",
            "dev.argus.taskmanager.devbuild.worktree",
            "bad",
            "",
        ] {
            assert!(adapter_gate_allowed(identifier, None, None, false, false));
        }
        assert!(adapter_gate_allowed(
            "dev.argus.taskmanager",
            flag,
            root,
            true,
            false
        ));
        // Test identities stay behind the explicit legacy entry.
        assert!(!adapter_gate_allowed(
            "dev.argus.taskmanager.test.reserve",
            None,
            None,
            false,
            false
        ));
        assert!(!adapter_gate_allowed(
            "dev.argus.taskmanager.test.reserve",
            None,
            root,
            true,
            false
        ));
        assert!(!adapter_gate_allowed(
            "dev.argus.taskmanager.test.reserve",
            flag,
            None,
            true,
            false
        ));
        assert!(!adapter_gate_allowed(
            "dev.argus.taskmanager.test.reserve",
            flag,
            root,
            false,
            false
        ));
    }

    #[test]
    fn one_experiment_at_a_time_holds_the_user_shell_lock() {
        let name = format!(
            r"Local\Argus.TaskbarReserveTest.{}.{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let first = acquire_named_lock(&name).expect("first owner");
        let busy = name.clone();
        assert!(
            !std::thread::spawn(move || acquire_named_lock(&busy).is_some())
                .join()
                .unwrap()
        );
        drop(first);
        let free = name.clone();
        assert!(
            std::thread::spawn(move || acquire_named_lock(&free).is_some())
                .join()
                .unwrap()
        );
    }

    #[test]
    fn registry_matches_full_guid_and_executable_path_uniquely() {
        let registry = TempRegistry::new("match");
        let dir = temp_records("match");
        let store = test_store(&registry, dir);
        let guid = store.guid(0).unwrap();
        let text = guid_text(&guid);
        let other = slot_guid(&store.identifier, &store.executable, 1);
        registry.add_key(
            "other-guid",
            &guid_text(&other),
            r"c:\program files\argus\argus.exe",
            None,
            false,
        );
        registry.add_key("other-path", &text, r"C:\Other\argus.exe", None, false);
        let third = slot_guid(&store.identifier, &store.executable, 2);
        registry.add_key(
            "other-guid-again",
            &guid_text(&third),
            r"C:\Program Files\Argus\argus.exe",
            None,
            false,
        );
        assert_eq!(store.find_key(0), Ok(None));
        registry.add_key(
            "mine",
            &text.to_ascii_lowercase(),
            r"c:/program files/argus/ARGUS.EXE",
            Some(0),
            false,
        );
        assert_eq!(store.find_key(0), Ok(Some("mine".into())));
        registry.add_key(
            "mine-too",
            &text,
            r"C:\Program Files\Argus\argus.exe",
            None,
            false,
        );
        assert_eq!(store.find_key(0), Err(()));
        assert_eq!(store.promoted(0), Err(()));
        let _ = std::fs::remove_dir_all(&store.record_dir);
    }

    #[test]
    fn actual_registry_write_restore_and_external_change() {
        let registry = TempRegistry::new("restore");
        let dir = temp_records("restore");
        let store = test_store(&registry, dir);
        let guid = store.guid(0).unwrap();
        registry.add_key(
            "slot",
            &guid_text(&guid),
            r"C:\Program Files\Argus\argus.exe",
            None,
            false,
        );
        assert_eq!(store.promoted(0), Ok(Promoted::Missing));
        let edit = super::super::edit_before(Promoted::Missing).unwrap();
        store.save_recovery(0, edit).unwrap();
        store.set_promoted(0, Promoted::Value(1)).unwrap();
        assert_eq!(store.promoted(0), Ok(Promoted::Value(1)));
        // Restoring removes only the value; Explorer's cache key stays.
        store.set_promoted(0, Promoted::Missing).unwrap();
        assert_eq!(store.promoted(0), Ok(Promoted::Missing));
        assert!(registry.key_exists("slot"));
        store.clear_recovery(0).unwrap();
        assert!(!record_path(&store.record_dir, 0).exists());
        let _ = std::fs::remove_dir_all(&store.record_dir);

        // An original value of 0 comes back, and promotion refuses a
        // concurrent external edit made after the record was saved.
        let registry = TempRegistry::new("restore-zero");
        let dir = temp_records("restore-zero");
        let store = test_store(&registry, dir);
        registry.add_key(
            "zero",
            &guid_text(&guid),
            r"C:\Program Files\Argus\argus.exe",
            Some(0),
            false,
        );
        let edit_zero = super::super::edit_before(Promoted::Value(0)).unwrap();
        store.save_recovery(0, edit_zero).unwrap();
        registry.set_promoted("zero", 2);
        assert_eq!(store.set_promoted(0, Promoted::Value(1)), Err(()));
        assert_eq!(registry.promoted("zero"), Some(2));
        store.clear_recovery(0).unwrap();

        // Rollback must not delete an externally promoted value when this
        // process never got to write its own promotion.
        let edit = super::super::edit_before(Promoted::Missing).unwrap();
        registry.set_promoted("zero", 1);
        store.save_recovery(0, edit).unwrap();
        assert_eq!(store.set_promoted(0, Promoted::Value(1)), Err(()));
        store.set_promoted(0, Promoted::Missing).unwrap();
        assert_eq!(registry.promoted("zero"), Some(1));
        store.clear_recovery(0).unwrap();

        registry.set_promoted("zero", 0);
        store.save_recovery(0, edit_zero).unwrap();
        store.set_promoted(0, Promoted::Value(1)).unwrap();
        registry.set_promoted("zero", 2);
        store.set_promoted(0, Promoted::Value(0)).unwrap();
        assert_eq!(registry.promoted("zero"), Some(2));
        store.clear_recovery(0).unwrap();
        let _ = std::fs::remove_dir_all(&store.record_dir);
    }

    #[test]
    fn failed_confirmation_rolls_back_verified_write_on_same_key() {
        for before in [None, Some(0u32)] {
            let label = format!("confirm-rollback-{before:?}");
            let registry = TempRegistry::new(&label);
            let dir = temp_records(&label);
            let store = test_store(&registry, dir.clone());
            let guid = store.guid(0).unwrap();
            registry.add_key(
                "slot",
                &guid_text(&guid),
                r"C:\Program Files\Argus\argus.exe",
                before,
                false,
            );
            let value = before.map(Promoted::Value).unwrap_or(Promoted::Missing);
            let edit = super::super::edit_before(value).unwrap();
            store.save_recovery(0, edit).unwrap();
            super::FAIL_CONFIRM.with(|fail| fail.set(true));
            assert_eq!(store.set_promoted(0, Promoted::Value(1)), Err(()));
            assert_eq!(registry.promoted("slot"), before, "{before:?}");
            assert!(!record_path(&dir, 0).exists(), "{before:?}");
            assert!(!store.known_write(0), "{before:?}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn failed_rollback_keeps_in_process_known_write_for_retry_and_crash_stays_conservative() {
        // Same process: the verified write is kept for bounded cleanup retry
        // even though the on-disk record is still unconfirmed.
        let registry = TempRegistry::new("rollback-retry");
        let dir = temp_records("rollback-retry");
        let store = test_store(&registry, dir.clone());
        let guid = store.guid(0).unwrap();
        registry.add_key(
            "slot",
            &guid_text(&guid),
            r"C:\Program Files\Argus\argus.exe",
            Some(0),
            false,
        );
        let edit = super::super::edit_before(Promoted::Value(0)).unwrap();
        store.save_recovery(0, edit).unwrap();
        super::FAIL_CONFIRM.with(|fail| fail.set(true));
        super::FAIL_ROLLBACK.with(|fail| fail.set(true));
        assert_eq!(store.set_promoted(0, Promoted::Value(1)), Err(()));
        assert_eq!(registry.promoted("slot"), Some(1));
        assert!(record_path(&dir, 0).exists());
        assert!(store.known_write(0));
        assert_eq!(store.set_promoted(0, Promoted::Value(0)), Ok(()));
        assert_eq!(registry.promoted("slot"), Some(0));
        assert!(!store.known_write(0));
        store.clear_recovery(0).unwrap();
        assert!(!record_path(&dir, 0).exists());
        let _ = std::fs::remove_dir_all(&dir);

        // Crash/new process: losing the in-memory proof leaves the
        // unconfirmed record conservative and never rewrites the registry.
        let registry = TempRegistry::new("rollback-crash");
        let dir = temp_records("rollback-crash");
        let store = test_store(&registry, dir.clone());
        let guid = store.guid(0).unwrap();
        registry.add_key(
            "slot",
            &guid_text(&guid),
            r"C:\Program Files\Argus\argus.exe",
            Some(0),
            false,
        );
        let edit = super::super::edit_before(Promoted::Value(0)).unwrap();
        store.save_recovery(0, edit).unwrap();
        super::FAIL_CONFIRM.with(|fail| fail.set(true));
        super::FAIL_ROLLBACK.with(|fail| fail.set(true));
        assert_eq!(store.set_promoted(0, Promoted::Value(1)), Err(()));
        assert_eq!(registry.promoted("slot"), Some(1));
        assert!(record_path(&dir, 0).exists());
        let restarted = test_store(&registry, dir.clone());
        assert_eq!(restarted.recover(), Ok(()));
        assert_eq!(registry.promoted("slot"), Some(1));
        assert!(!record_path(&dir, 0).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_restores_own_written_value_and_skips_external_changes() {
        let registry = TempRegistry::new("recover");
        let dir = temp_records("recover");
        let store = test_store(&registry, dir);
        let guid = store.guid(0).unwrap();
        registry.add_key(
            "slot",
            &guid_text(&guid),
            r"C:\Program Files\Argus\argus.exe",
            None,
            false,
        );
        let edit = super::super::edit_before(Promoted::Missing).unwrap();
        store.save_recovery(0, edit).unwrap();
        store.set_promoted(0, Promoted::Value(1)).unwrap();
        // The record stays until restored: this is the crash window.
        assert!(record_path(&store.record_dir, 0).exists());
        store.recover().unwrap();
        assert_eq!(store.promoted(0), Ok(Promoted::Missing));
        assert!(!record_path(&store.record_dir, 0).exists());
        assert!(registry.key_exists("slot"));

        // A later external edit survives recovery.
        store.save_recovery(0, edit).unwrap();
        store.set_promoted(0, Promoted::Value(1)).unwrap();
        registry.set_promoted("slot", 0);
        store.recover().unwrap();
        assert_eq!(registry.promoted("slot"), Some(0));
        assert!(!record_path(&store.record_dir, 0).exists());
        let _ = std::fs::remove_dir_all(&store.record_dir);
    }

    #[test]
    fn stable_slot_guids_keep_existing_ids_and_extend_without_collision() {
        let path = Path::new(r"C:\Program Files\Argus\argus.exe");
        let text = |slot: SlotId| guid_text(&slot_guid("dev.argus.taskmanager", path, slot));
        // The three previously accepted slots must keep their exact GUIDs.
        assert_eq!(text(0), "{FFEDCF20-DB31-8CD3-B854-4EF7DB26A53B}");
        assert_eq!(text(1), "{08A7CE9A-CBBB-85B8-9DF8-CE50ECA6308D}");
        assert_eq!(text(2), "{D3F0AB5F-1BF3-8C91-92B4-93BD4776F1D2}");
        // Slot 255 keeps the single-byte encoding; larger ids use the
        // distinct extended encoding and remain unique.
        assert_eq!(text(255), "{3F2FF25E-ADD3-8B7F-B4D3-A4FD4D33BF65}");
        assert_ne!(text(255), text(256));
        assert_ne!(text(256), text(257));
        assert_ne!(text(256), text(1_000));
        assert_ne!(text(1_000), text(1_001));
    }

    #[test]
    fn recovery_restores_legacy_high_slot_records_and_ignores_foreign_ones() {
        let registry = TempRegistry::new("unlimited-recover");
        let dir = temp_records("unlimited-recover");
        let store = test_store(&registry, dir.clone());

        // A v1 legacy record with slot 2 written before this change: same
        // numeric slot and GUID, restored to its original value.
        let legacy_guid = store.guid(2).unwrap();
        registry.add_key(
            "legacy-slot-2",
            &guid_text(&legacy_guid),
            r"C:\Program Files\Argus\argus.exe",
            Some(1),
            false,
        );
        let legacy = serde_json::json!({
            "version": 1,
            "identifier": "dev.argus.taskmanager.test.reserve",
            "slot": 2u32,
            "guid": guid_text(&legacy_guid),
            "executable": r"C:\Program Files\Argus\argus.exe",
            "before": 0u32,
            "wrote": 1u32,
            "confirmed": true,
        });
        std::fs::write(record_path(&dir, 2), serde_json::to_vec(&legacy).unwrap()).unwrap();

        // Slots beyond the old three-slot range use the same record format.
        for (name, slot) in [("slot-3", 3u64), ("slot-300", 300u64)] {
            let guid = store.guid(slot).unwrap();
            registry.add_key(
                name,
                &guid_text(&guid),
                r"C:\Program Files\Argus\argus.exe",
                Some(0),
                false,
            );
            let edit = super::super::edit_before(Promoted::Value(0)).unwrap();
            store.save_recovery(slot, edit).unwrap();
            store.set_promoted(slot, Promoted::Value(1)).unwrap();
            assert_eq!(registry.promoted(name), Some(1));
        }
        assert_eq!(store.recover(), Ok(()));
        assert_eq!(registry.promoted("legacy-slot-2"), Some(0));
        assert_eq!(registry.promoted("slot-3"), Some(0));
        assert_eq!(registry.promoted("slot-300"), Some(0));
        assert!(registry.key_exists("legacy-slot-2"));
        assert!(!record_path(&dir, 2).exists());
        assert!(!record_path(&dir, 3).exists());
        assert!(!record_path(&dir, 300).exists());

        // A record that does not prove this identity is left untouched and
        // its unrelated notification icon value is never written.
        let foreign_guid = slot_guid(
            "dev.argus.taskmanager.other",
            Path::new(r"C:\Program Files\Argus\argus.exe"),
            7,
        );
        registry.add_key(
            "foreign-slot-7",
            &guid_text(&foreign_guid),
            r"C:\Program Files\Argus\argus.exe",
            Some(1),
            false,
        );
        let foreign = serde_json::json!({
            "version": 1,
            "identifier": "dev.argus.taskmanager.other",
            "slot": 7u32,
            "guid": guid_text(&foreign_guid),
            "executable": r"C:\Program Files\Argus\argus.exe",
            "before": 0u32,
            "wrote": 1u32,
            "confirmed": true,
        });
        let foreign_path = record_path(&dir, 7);
        std::fs::write(&foreign_path, serde_json::to_vec(&foreign).unwrap()).unwrap();
        assert_eq!(store.recover(), Err(()));
        assert_eq!(registry.promoted("foreign-slot-7"), Some(1));
        assert!(foreign_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_dword_or_corrupt_records_are_rejected() {
        let registry = TempRegistry::new("kinds");
        let dir = temp_records("kinds");
        let store = test_store(&registry, dir);
        let guid = store.guid(0).unwrap();
        registry.add_key(
            "slot",
            &guid_text(&guid),
            r"C:\Program Files\Argus\argus.exe",
            Some(1),
            true,
        );
        assert_eq!(store.promoted(0), Err(()));
        let _ = std::fs::remove_dir_all(&store.record_dir);
    }

    #[test]
    fn malformed_identity_keeps_the_recovery_record() {
        let registry = TempRegistry::new("malformed");
        let dir = temp_records("malformed");
        let store = test_store(&registry, dir);
        let guid = store.guid(0).unwrap();
        registry.add_key(
            "slot",
            &guid_text(&guid),
            r"C:\Program Files\Argus\argus.exe",
            None,
            false,
        );
        let edit = super::super::edit_before(Promoted::Missing).unwrap();
        store.save_recovery(0, edit).unwrap();
        store.set_promoted(0, Promoted::Value(1)).unwrap();
        registry.add_key(
            "corrupt",
            &guid_text(&guid)[..20],
            r"C:\Program Files\Argus\argus.exe",
            None,
            false,
        );
        assert_eq!(store.find_key(0), Err(()));
        assert_eq!(store.recover(), Err(()));
        assert!(record_path(&store.record_dir, 0).exists());
        assert_eq!(registry.promoted("slot"), Some(1));
        let _ = std::fs::remove_dir_all(&store.record_dir);
    }

    #[test]
    fn unsupported_icon_guid_shape_keeps_record_and_writes_nothing() {
        let registry = TempRegistry::new("guid-shape");
        let dir = temp_records("guid-shape");
        let store = test_store(&registry, dir);
        let guid = store.guid(0).unwrap();
        registry.add_key(
            "slot",
            &guid_text(&guid),
            r"C:\Program Files\Argus\argus.exe",
            Some(0),
            false,
        );
        registry.set_binary("slot", "IconGuid", &[1, 2, 3, 4]);
        assert_eq!(store.find_key(0), Err(()));
        assert_eq!(store.promoted(0), Err(()));
        let edit = super::super::edit_before(Promoted::Missing).unwrap();
        store.save_recovery(0, edit).unwrap();
        assert_eq!(store.set_promoted(0, Promoted::Value(1)), Err(()));
        // An unconfirmed record is discarded from its own identity alone;
        // no registry enumeration or write may depend on the corrupt key.
        assert_eq!(store.recover(), Ok(()));
        assert!(!record_path(&store.record_dir, 0).exists());
        assert_eq!(registry.promoted("slot"), Some(0));
        let _ = std::fs::remove_dir_all(&store.record_dir);
    }

    #[test]
    fn unreadable_subkey_keeps_the_recovery_record() {
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                super::FAIL_OPEN.with(|fail| *fail.borrow_mut() = None);
            }
        }
        let registry = TempRegistry::new("partial");
        let dir = temp_records("partial");
        let store = test_store(&registry, dir);
        let guid = store.guid(0).unwrap();
        registry.add_key(
            "slot",
            &guid_text(&guid),
            r"C:\Program Files\Argus\argus.exe",
            None,
            false,
        );
        let edit = super::super::edit_before(Promoted::Missing).unwrap();
        store.save_recovery(0, edit).unwrap();
        store.set_promoted(0, Promoted::Value(1)).unwrap();
        registry.add_key(
            "opaque",
            &guid_text(&slot_guid(&store.identifier, &store.executable, 2)),
            r"C:\Other\app.exe",
            None,
            false,
        );
        let _clear = Clear;
        let blocked = format!(r"{}\opaque", registry.root);
        super::FAIL_OPEN.with(|fail| *fail.borrow_mut() = Some(blocked));
        assert_eq!(store.find_key(0), Err(()));
        assert_eq!(store.recover(), Err(()));
        assert!(record_path(&store.record_dir, 0).exists());
        assert_eq!(registry.promoted("slot"), Some(1));
        assert!(registry.key_exists("slot"));
        drop(_clear);
        store.recover().unwrap();
        assert!(!record_path(&store.record_dir, 0).exists());
        assert_eq!(registry.promoted("slot"), None);
        assert!(registry.key_exists("slot"));
        let _ = std::fs::remove_dir_all(&store.record_dir);
    }

    #[test]
    fn legacy_entries_without_icon_guid_promote_and_recover_when_mixed_with_slot() {
        use windows::Win32::UI::Shell::FOLDERID_System;
        let registry = TempRegistry::new("legacy-mixed");
        let dir = temp_records("legacy-mixed");
        let store = test_store(&registry, dir);
        let guid = store.guid(0).unwrap();
        let known_folder_alias = format!(r"{}\other.exe", guid_text(&FOLDERID_System));
        registry.add_key_with(
            "legacy-absolute",
            None,
            Some(r"C:\Other\legacy.exe"),
            None,
            false,
        );
        registry.add_key_with(
            "legacy-known-folder",
            None,
            Some(&known_folder_alias),
            None,
            false,
        );
        registry.add_key(
            "slot",
            &guid_text(&guid),
            r"C:\Program Files\Argus\argus.exe",
            None,
            false,
        );
        assert_eq!(store.find_key(0), Ok(Some("slot".into())));
        let edit = super::super::edit_before(Promoted::Missing).unwrap();
        store.save_recovery(0, edit).unwrap();
        store.set_promoted(0, Promoted::Value(1)).unwrap();
        assert_eq!(store.promoted(0), Ok(Promoted::Value(1)));
        store.recover().unwrap();
        assert_eq!(store.promoted(0), Ok(Promoted::Missing));
        assert!(!record_path(&store.record_dir, 0).exists());
        assert!(registry.key_exists("legacy-absolute"));
        assert!(registry.key_exists("legacy-known-folder"));
        assert!(registry.key_exists("slot"));
        let _ = std::fs::remove_dir_all(&store.record_dir);
    }

    #[test]
    fn known_folder_alias_matches_guid_slot_path() {
        use windows::Win32::UI::Shell::FOLDERID_System;
        let registry = TempRegistry::new("alias-match");
        let dir = temp_records("alias-match");
        let executable = known_folder(&FOLDERID_System)
            .expect("system known folder")
            .join("argus-reserve-test.exe");
        let mut store = Store::new("dev.argus.taskmanager.test.reserve".into(), executable, dir);
        store.settings_path = registry.root.clone();
        let guid = store.guid(0).unwrap();
        let alias = format!(r"{}\argus-reserve-test.exe", guid_text(&FOLDERID_System));
        registry.add_key("slot", &guid_text(&guid), &alias, Some(0), false);
        registry.add_key_with(
            "legacy-other",
            None,
            Some(&format!(r"{}\other.exe", guid_text(&FOLDERID_System))),
            None,
            false,
        );
        assert_eq!(store.find_key(0), Ok(Some("slot".into())));
        let edit = super::super::edit_before(Promoted::Value(0)).unwrap();
        store.save_recovery(0, edit).unwrap();
        store.set_promoted(0, Promoted::Value(1)).unwrap();
        assert_eq!(registry.promoted("slot"), Some(1));
        store.set_promoted(0, Promoted::Value(0)).unwrap();
        assert_eq!(registry.promoted("slot"), Some(0));
        store.clear_recovery(0).unwrap();
        let _ = std::fs::remove_dir_all(&store.record_dir);
    }

    #[test]
    fn legacy_entries_that_cannot_be_ruled_out_reject_writes_and_discard_unconfirmed_record() {
        use windows::Win32::UI::Shell::FOLDERID_System;
        fn rejects_registry_ops(
            label: &str,
            with_slot: bool,
            add_legacy: impl FnOnce(&TempRegistry),
        ) {
            let registry = TempRegistry::new(label);
            let dir = temp_records(label);
            let store = test_store(&registry, dir);
            let guid = store.guid(0).unwrap();
            if with_slot {
                registry.add_key(
                    "slot",
                    &guid_text(&guid),
                    r"C:\Program Files\Argus\argus.exe",
                    Some(0),
                    false,
                );
            }
            let before = if with_slot {
                Promoted::Value(0)
            } else {
                Promoted::Missing
            };
            let edit = super::super::edit_before(before).unwrap();
            store.save_recovery(0, edit).unwrap();
            add_legacy(&registry);
            assert_eq!(store.find_key(0), Err(()), "{label}");
            assert_eq!(
                store.set_promoted(0, Promoted::Value(1)),
                Err(()),
                "{label}"
            );
            assert_eq!(registry.promoted("other"), None, "{label}");
            if with_slot {
                assert_eq!(registry.promoted("slot"), Some(0), "{label}");
            } else {
                assert!(!registry.key_exists("slot"), "{label}");
            }
            // The unconfirmed record must be cleaned directly after its own
            // identity check, without enumerating these ambiguous registry
            // entries, and must never write the registry.
            assert_eq!(store.recover(), Ok(()), "{label}");
            assert!(!record_path(&store.record_dir, 0).exists(), "{label}");
            if with_slot {
                assert_eq!(registry.promoted("slot"), Some(0), "{label}");
            } else {
                assert!(!registry.key_exists("slot"), "{label}");
            }
            let _ = std::fs::remove_dir_all(&store.record_dir);
        }

        rejects_registry_ops("legacy-same", true, |registry| {
            registry.add_key_with(
                "other",
                None,
                Some(r"c:/program files/argus/ARGUS.EXE"),
                None,
                false,
            );
        });
        rejects_registry_ops("legacy-missing", true, |registry| {
            registry.add_key_with("other", None, None, None, false);
        });
        rejects_registry_ops("legacy-wrong-type", true, |registry| {
            registry.add_key_with("other", None, None, None, false);
            registry.set_binary("other", "ExecutablePath", &[1, 2, 3, 4]);
        });
        rejects_registry_ops("legacy-bad-alias", true, |registry| {
            registry.add_key_with("other", None, Some(r"{not-a-guid}\other.exe"), None, false);
        });
        rejects_registry_ops("legacy-unresolved-alias", true, |registry| {
            registry.add_key_with(
                "other",
                None,
                Some(r"{00000000-0000-0000-0000-000000000000}\other.exe"),
                None,
                false,
            );
        });
        let folder = guid_text(&FOLDERID_System);
        let invalid_paths = [
            ("legacy-empty", String::new()),
            ("legacy-relative", r"Argus\argus.exe".into()),
            ("legacy-drive-relative", r"C:argus.exe".into()),
            ("legacy-drive-root", r"C:\".into()),
            ("legacy-rooted", r"\argus.exe".into()),
            ("legacy-dot", r"C:\Program Files\Argus\.\argus.exe".into()),
            (
                "legacy-parent",
                r"C:\Program Files\Argus\..\Argus\argus.exe".into(),
            ),
            ("legacy-alias-empty", format!("{folder}\\")),
            (
                "legacy-alias-drive",
                format!(r"{folder}\C:\Windows\other.exe"),
            ),
            (
                "legacy-alias-drive-relative",
                format!(r"{folder}\C:other.exe"),
            ),
            ("legacy-alias-rooted", format!(r"{folder}\\other.exe")),
            ("legacy-alias-dot", format!(r"{folder}\.\other.exe")),
            ("legacy-alias-parent", format!(r"{folder}\..\other.exe")),
        ];
        for (label, path) in invalid_paths {
            rejects_registry_ops(label, false, |registry| {
                registry.add_key_with("other", None, Some(&path), None, false);
            });
        }
    }

    #[test]
    fn unconfirmed_record_never_reverts_external_or_ambiguous_promotion() {
        for before in [None, Some(0)] {
            let registry = TempRegistry::new(&format!("planned-{before:?}"));
            let dir = temp_records(&format!("planned-{before:?}"));
            let store = test_store(&registry, dir.clone());
            let guid = store.guid(0).unwrap();
            registry.add_key(
                "slot",
                &guid_text(&guid),
                r"C:\Program Files\Argus\argus.exe",
                before,
                false,
            );
            let value = before.map(Promoted::Value).unwrap_or(Promoted::Missing);
            let edit = super::super::edit_before(value).unwrap();
            store.save_recovery(0, edit).unwrap();
            // The process dies before the promotion write is confirmed;
            // Explorer or the user sets the same value in the meantime.
            registry.set_promoted("slot", 1);
            let restarted = test_store(&registry, dir.clone());
            assert_eq!(restarted.recover(), Ok(()));
            assert_eq!(
                registry.promoted("slot"),
                Some(1),
                "an unconfirmed same-value write must stay untouched ({before:?})"
            );
            assert!(!record_path(&dir, 0).exists());
            let _ = std::fs::remove_dir_all(&dir);
        }

        // A confirmed write still restores after a restart.
        let registry = TempRegistry::new("confirmed-restart");
        let dir = temp_records("confirmed-restart");
        let store = test_store(&registry, dir.clone());
        let guid = store.guid(0).unwrap();
        registry.add_key(
            "slot",
            &guid_text(&guid),
            r"C:\Program Files\Argus\argus.exe",
            Some(0),
            false,
        );
        let edit = super::super::edit_before(Promoted::Value(0)).unwrap();
        store.save_recovery(0, edit).unwrap();
        store.set_promoted(0, Promoted::Value(1)).unwrap();
        assert_eq!(registry.promoted("slot"), Some(1));
        let restarted = test_store(&registry, dir.clone());
        assert_eq!(restarted.recover(), Ok(()));
        assert_eq!(registry.promoted("slot"), Some(0));
        assert!(!record_path(&dir, 0).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn opened_key_rechecks_identity_before_any_write() {
        let registry = TempRegistry::new("identity-recheck");
        let dir = temp_records("identity-recheck");
        let store = test_store(&registry, dir);
        let guid = store.guid(0).unwrap();
        registry.add_key(
            "slot",
            &guid_text(&guid),
            r"C:\Program Files\Argus\argus.exe",
            Some(0),
            false,
        );
        assert!(store.open_matching(0, "slot", KEY_READ).is_ok());
        registry.set_string("slot", "ExecutablePath", r"C:\Other\argus.exe");
        assert!(store.open_matching(0, "slot", KEY_READ).is_err());
        registry.set_string(
            "slot",
            "ExecutablePath",
            r"C:\Program Files\Argus\argus.exe",
        );
        registry.set_string(
            "slot",
            "IconGuid",
            &guid_text(&slot_guid(&store.identifier, &store.executable, 1)),
        );
        assert!(store.open_matching(0, "slot", KEY_READ).is_err());
        let _ = std::fs::remove_dir_all(record_path(&store.record_dir, 0).parent().unwrap());
    }

    #[test]
    fn key_wait_cancels_promptly_and_accepts_a_delayed_key() {
        use std::cell::Cell;
        let registry = TempRegistry::new("wait-cancel");
        let dir = temp_records("wait-cancel");
        let store = test_store(&registry, dir.clone());
        let polls = Cell::new(0);
        let started = Instant::now();
        let result = store.wait_keys_checked(&[0], &|| {
            let next = polls.get() + 1;
            polls.set(next);
            next <= 2
        });
        assert_eq!(result, Err(()));
        assert_eq!(polls.get(), 3);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "a closed/disabled gate must cancel the key wait well before the 800 ms deadline: {:?}",
            started.elapsed()
        );
        let _ = std::fs::remove_dir_all(&dir);

        let registry = TempRegistry::new("wait-delayed");
        let dir = temp_records("wait-delayed");
        let store = test_store(&registry, dir.clone());
        let guid = store.guid(0).unwrap();
        let guid_text = guid_text(&guid);
        let root = registry.root.clone();
        let polls = Cell::new(0);
        let result = store.wait_keys_checked(&[0], &|| {
            let next = polls.get() + 1;
            polls.set(next);
            if next == 2 {
                create_key_under(
                    &root,
                    "slot",
                    Some(&guid_text),
                    Some(r"C:\Program Files\Argus\argus.exe"),
                    None,
                    false,
                );
            }
            true
        });
        assert_eq!(result, Ok(()));
        assert_eq!(store.find_key(0), Ok(Some("slot".into())));
        assert_eq!(polls.get(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_batch_key_wait_shares_one_deadline_across_all_slots() {
        let registry = TempRegistry::new("batch-wait");
        let dir = temp_records("batch-wait");
        let store = test_store(&registry, dir.clone());
        let started = Instant::now();
        assert_eq!(store.wait_keys_checked(&[0, 3, 300], &|| true), Err(()));
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(700) && elapsed < Duration::from_millis(1_400),
            "three missing keys share one 800 ms deadline, not 3 x 800 ms: {elapsed:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unconfirmed_recovery_skips_notification_registry_entirely() {
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                super::FAIL_OPEN.with(|fail| *fail.borrow_mut() = None);
            }
        }
        let registry = TempRegistry::new("unconfirmed-skip");
        let dir = temp_records("unconfirmed-skip");
        let store = test_store(&registry, dir.clone());
        let guid = store.guid(0).unwrap();
        registry.add_key(
            "slot",
            &guid_text(&guid),
            r"C:\Program Files\Argus\argus.exe",
            Some(0),
            false,
        );
        let edit = super::super::edit_before(Promoted::Value(0)).unwrap();
        store.save_recovery(0, edit).unwrap();
        let _clear = Clear;
        // Block even opening the notification settings root: recovery of an
        // unconfirmed record must not enumerate or query it at all.
        let blocked = registry.root.clone();
        super::FAIL_OPEN.with(|fail| *fail.borrow_mut() = Some(blocked));
        let restarted = test_store(&registry, dir.clone());
        assert_eq!(restarted.recover(), Ok(()));
        assert!(!record_path(&dir, 0).exists());
        drop(_clear);
        assert_eq!(registry.promoted("slot"), Some(0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn real_adapter_remove_result_classification_keeps_unproven_icons_tracked() {
        assert_eq!(classify_remove(false, false, None), RemoveOutcome::HostLost);
        assert!(classify_remove(false, false, None).cleared());
        assert_eq!(classify_remove(true, true, None), RemoveOutcome::Removed);
        assert!(classify_remove(true, true, None).cleared());
        assert_eq!(
            classify_remove(true, false, Some([1, 2, 3, 4])),
            RemoveOutcome::StillPresent
        );
        assert!(!classify_remove(true, false, Some([1, 2, 3, 4])).cleared());
        assert_eq!(
            classify_remove(true, false, None),
            RemoveOutcome::Unconfirmed
        );
        assert!(
            !classify_remove(true, false, None).cleared(),
            "failed NIM_DELETE with no GetRect geometry is not proof of removal"
        );
    }

    #[test]
    fn readd_checks_gate_before_delete_after_delete_and_after_add() {
        use std::cell::Cell;
        let deletes = Cell::new(0);
        let adds = Cell::new(0);

        // Cancelled before the delete: neither shell call runs.
        let allowed = Cell::new(false);
        let outcome = run_readd(
            &|| allowed.get(),
            || {
                deletes.set(deletes.get() + 1);
                true
            },
            || {
                adds.set(adds.get() + 1);
                true
            },
        );
        assert_eq!(outcome.result, Err(()));
        assert!(!outcome.deleted && !outcome.added);
        assert_eq!((deletes.get(), adds.get()), (0, 0));

        // Cancelled during NIM_DELETE: no NIM_ADD may mount a stale icon,
        // while the confirmed delete is reported so tracking can end cleanly.
        let allowed = Cell::new(true);
        let outcome = run_readd(
            &|| allowed.get(),
            || {
                deletes.set(deletes.get() + 1);
                allowed.set(false);
                true
            },
            || {
                adds.set(adds.get() + 1);
                true
            },
        );
        assert_eq!(outcome.result, Err(()));
        assert!(outcome.deleted && !outcome.added);
        assert_eq!((deletes.get(), adds.get()), (1, 0));

        // Cancelled during NIM_ADD: the result is an error so cleanup runs.
        let allowed = Cell::new(true);
        let outcome = run_readd(
            &|| allowed.get(),
            || {
                deletes.set(deletes.get() + 1);
                true
            },
            || {
                adds.set(adds.get() + 1);
                allowed.set(false);
                true
            },
        );
        assert_eq!(outcome.result, Err(()));
        assert!(outcome.deleted && outcome.added);
        assert_eq!((deletes.get(), adds.get()), (2, 1));

        // Bounded success path calls both shells in order.
        let allowed = Cell::new(true);
        let outcome = run_readd(
            &|| allowed.get(),
            || {
                deletes.set(deletes.get() + 1);
                true
            },
            || {
                adds.set(adds.get() + 1);
                true
            },
        );
        assert_eq!(outcome.result, Ok(()));
        assert!(outcome.deleted && outcome.added);
        assert_eq!((deletes.get(), adds.get()), (3, 2));
    }
}
