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
    const LANG_JAPANESE: u16 = 0x11;
    match unsafe { GetUserDefaultUILanguage() } & PRIMARY_LANGUAGE_MASK {
        LANG_CHINESE => Language::TraditionalChinese,
        LANG_JAPANESE => Language::Japanese,
        _ => Language::English,
    }
}

#[cfg(not(windows))]
pub fn system_language() -> Language {
    match std::env::var("LANG") {
        Ok(lang) if lang.starts_with("zh") => Language::TraditionalChinese,
        Ok(lang) if lang.starts_with("ja") => Language::Japanese,
        _ => Language::English,
    }
}

/// Whether the console window belongs to this process alone, as it does when
/// the program was started by double-click rather than from a prompt or a script.
#[cfg(windows)]
pub fn owns_console() -> bool {
    use windows_sys::Win32::System::Console::GetConsoleProcessList;
    let mut processes = [0u32; 2];
    unsafe { GetConsoleProcessList(processes.as_mut_ptr(), processes.len() as u32) == 1 }
}

#[cfg(not(windows))]
pub fn owns_console() -> bool {
    false
}

/// Raises the program to ordinary priority when it was started below that,
/// which is how Task Scheduler starts a task by default. Every packet between
/// this machine and its clients waits for this program, so once another process
/// kept the processors busy, one started that way lost most of its connections.
/// A higher priority is left alone; it gained nothing over the ordinary one.
#[cfg(windows)]
pub fn ensure_ordinary_priority() {
    use windows_sys::Win32::System::Threading::{
        BELOW_NORMAL_PRIORITY_CLASS, GetCurrentProcess, GetPriorityClass, IDLE_PRIORITY_CLASS,
        NORMAL_PRIORITY_CLASS, SetPriorityClass,
    };
    unsafe {
        let process = GetCurrentProcess();
        if matches!(
            GetPriorityClass(process),
            BELOW_NORMAL_PRIORITY_CLASS | IDLE_PRIORITY_CLASS
        ) {
            SetPriorityClass(process, NORMAL_PRIORITY_CLASS);
        }
    }
}

#[cfg(not(windows))]
pub fn ensure_ordinary_priority() {}

/// Makes the console show UTF-8, which is what this program prints. In a
/// window of its own it also turns QuickEdit off: with it on, one click in the
/// window starts a selection, and Windows then shows no further line of output
/// until a key is pressed.
#[cfg(windows)]
pub fn prepare_console() {
    use windows_sys::Win32::System::Console::{
        ENABLE_EXTENDED_FLAGS, ENABLE_QUICK_EDIT_MODE, GetConsoleMode, GetStdHandle,
        STD_INPUT_HANDLE, SetConsoleMode, SetConsoleOutputCP,
    };
    const CP_UTF8: u32 = 65001;
    unsafe { SetConsoleOutputCP(CP_UTF8) };
    // A borrowed console keeps the mode its owner chose.
    if owns_console() {
        unsafe {
            let input = GetStdHandle(STD_INPUT_HANDLE);
            let mut mode = 0;
            if GetConsoleMode(input, &mut mode) != 0 {
                SetConsoleMode(
                    input,
                    (mode & !ENABLE_QUICK_EDIT_MODE) | ENABLE_EXTENDED_FLAGS,
                );
            }
        }
    }
}

#[cfg(not(windows))]
pub fn prepare_console() {}

/// Completes when the user stops the program: Ctrl+C, Ctrl+Break, closing the
/// window, or Windows shutting down. Windows ends the process a few seconds
/// after the last two, whether or not it has finished.
#[cfg(windows)]
pub async fn stop_requested() {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_shutdown};
    let (Ok(mut c), Ok(mut r#break), Ok(mut close), Ok(mut shutdown)) =
        (ctrl_c(), ctrl_break(), ctrl_close(), ctrl_shutdown())
    else {
        // Windows then ends the process by itself.
        return std::future::pending().await;
    };
    tokio::select! {
        _ = c.recv() => {}
        _ = r#break.recv() => {}
        _ = close.recv() => {}
        _ = shutdown.recv() => {}
    }
}

#[cfg(not(windows))]
pub async fn stop_requested() {
    let _ = tokio::signal::ctrl_c().await;
}
