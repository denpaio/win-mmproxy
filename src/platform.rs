//! The few things that differ between Windows and the systems the tests run on.

use std::path::PathBuf;

use crate::log::Language;

/// The folder holding the executable, where the settings, the log and the
/// WinDivert files are looked for.
pub fn program_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."))
}

#[cfg(windows)]
pub fn local_timestamp() -> String {
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let mut now = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut now) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond
    )
}

#[cfg(not(windows))]
pub fn local_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format!(
        "{:02}:{:02}:{:02}Z",
        secs / 3600 % 24,
        secs / 60 % 60,
        secs % 60
    )
}

#[cfg(windows)]
pub fn system_language() -> Language {
    use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;
    const PRIMARY_LANGUAGE_MASK: u16 = 0x03ff;
    const LANG_CHINESE: u16 = 0x04;
    if unsafe { GetUserDefaultUILanguage() } & PRIMARY_LANGUAGE_MASK == LANG_CHINESE {
        Language::TraditionalChinese
    } else {
        Language::English
    }
}

#[cfg(not(windows))]
pub fn system_language() -> Language {
    match std::env::var("LANG") {
        Ok(lang) if lang.starts_with("zh") => Language::TraditionalChinese,
        _ => Language::English,
    }
}

/// Makes the console show UTF-8, which is what this program prints.
#[cfg(windows)]
pub fn prepare_console() {
    use windows_sys::Win32::System::Console::SetConsoleOutputCP;
    const CP_UTF8: u32 = 65001;
    unsafe { SetConsoleOutputCP(CP_UTF8) };
}

#[cfg(not(windows))]
pub fn prepare_console() {}
