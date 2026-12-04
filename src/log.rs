//! Console and file output, in English or Traditional Chinese.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

static CHINESE: AtomicBool = AtomicBool::new(false);
static LOG_FILE: Mutex<Option<File>> = Mutex::new(None);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    English,
    TraditionalChinese,
}

pub fn set_language(language: Language) {
    CHINESE.store(language == Language::TraditionalChinese, Ordering::Relaxed);
}

pub fn language() -> Language {
    if CHINESE.load(Ordering::Relaxed) {
        Language::TraditionalChinese
    } else {
        Language::English
    }
}

/// Also appends every line to `path`; a service has no console to show them on.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn log_to_file(path: &Path) -> std::io::Result<()> {
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    *LOG_FILE.lock().unwrap() = Some(file);
    Ok(())
}

pub fn write_line(message: &str) {
    let line = format!("[{}] {message}", crate::platform::local_timestamp());
    println!("{line}");
    if let Some(file) = LOG_FILE.lock().unwrap().as_mut() {
        let _ = writeln!(file, "{line}");
    }
}

/// Picks the English or the Traditional Chinese text by the current language.
#[macro_export]
macro_rules! text {
    ($en:literal, $zh:literal $(, $arg:expr)* $(,)?) => {
        match $crate::log::language() {
            $crate::log::Language::English => format!($en $(, $arg)*),
            $crate::log::Language::TraditionalChinese => format!($zh $(, $arg)*),
        }
    };
}

/// Logs a line in the current language.
#[macro_export]
macro_rules! say {
    ($($tt:tt)*) => {
        $crate::log::write_line(&$crate::text!($($tt)*))
    };
}
