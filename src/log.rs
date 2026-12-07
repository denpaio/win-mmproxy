//! Console and file output, in English, Traditional Chinese or Japanese.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

static LANGUAGE: AtomicU8 = AtomicU8::new(Language::English as u8);
static LOG_FILE: Mutex<Option<LogFile>> = Mutex::new(None);

/// At this size the log is renamed to [`OLD_LOG_EXTENSION`], replacing the
/// previous one, and a new file is started: the two together never take more
/// than twice this much disk.
const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
const OLD_LOG_EXTENSION: &str = "old.log";

struct LogFile {
    path: PathBuf,
    file: File,
    size: u64,
}

impl LogFile {
    fn open(path: &Path) -> std::io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            path: path.to_path_buf(),
            file,
            size,
        })
    }

    fn write_line(&mut self, line: &str) {
        if self.size >= MAX_LOG_BYTES {
            let _ = std::fs::rename(&self.path, self.path.with_extension(OLD_LOG_EXTENSION));
            if let Ok(fresh) = Self::open(&self.path) {
                *self = fresh;
            }
        }
        if writeln!(self.file, "{line}").is_ok() {
            self.size += line.len() as u64 + 1;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Language {
    English,
    TraditionalChinese,
    Japanese,
}

pub fn set_language(language: Language) {
    LANGUAGE.store(language as u8, Ordering::Relaxed);
}

pub fn language() -> Language {
    match LANGUAGE.load(Ordering::Relaxed) {
        value if value == Language::TraditionalChinese as u8 => Language::TraditionalChinese,
        value if value == Language::Japanese as u8 => Language::Japanese,
        _ => Language::English,
    }
}

/// Also appends every line to `path`; a service has no console to show them on.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn log_to_file(path: &Path) -> std::io::Result<()> {
    *LOG_FILE.lock().unwrap() = Some(LogFile::open(path)?);
    Ok(())
}

pub fn write_line(message: &str) {
    let line = format!("[{}] {message}", crate::platform::local_timestamp());
    println!("{line}");
    if let Some(file) = LOG_FILE.lock().unwrap().as_mut() {
        file.write_line(&line);
    }
}

/// Lets one message of a kind through per [`Limiter::INTERVAL`], so that a
/// flood of refused connections, or a health check that never sends a header,
/// cannot fill the window or the disk.
pub struct Limiter {
    state: Mutex<(Option<Instant>, u64)>,
}

impl Limiter {
    const INTERVAL: Duration = Duration::from_secs(10);

    pub const fn new() -> Self {
        Self {
            state: Mutex::new((None, 0)),
        }
    }

    /// `Some` when the message may be shown, carrying how many were left out
    /// since the last one that was.
    pub fn pass(&self) -> Option<u64> {
        self.pass_at(Instant::now())
    }

    fn pass_at(&self, now: Instant) -> Option<u64> {
        let mut state = self.state.lock().unwrap();
        let (last, skipped) = &mut *state;
        if last.is_some_and(|last| now.duration_since(last) < Self::INTERVAL) {
            *skipped += 1;
            return None;
        }
        *last = Some(now);
        Some(std::mem::take(skipped))
    }
}

/// What a limited message ends with when others like it were left out.
pub fn left_out_note(count: u64) -> String {
    if count == 0 {
        String::new()
    } else {
        crate::text!(
            " ({} more like this were not shown.)",
            "（另有 {} 則同類訊息沒有顯示。）",
            "（同様のメッセージがほかに {} 件あり、表示していません。）",
            count
        )
    }
}

/// Picks the English, Traditional Chinese or Japanese text by the current
/// language.
#[macro_export]
macro_rules! text {
    ($en:literal, $zh:literal, $ja:literal $(, $arg:expr)* $(,)?) => {
        match $crate::log::language() {
            $crate::log::Language::English => format!($en $(, $arg)*),
            $crate::log::Language::TraditionalChinese => format!($zh $(, $arg)*),
            $crate::log::Language::Japanese => format!($ja $(, $arg)*),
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

/// Logs a line unless `$limiter` let one through within its interval.
#[macro_export]
macro_rules! say_limited {
    ($limiter:expr, $($tt:tt)*) => {
        if let Some(left_out) = $limiter.pass() {
            $crate::log::write_line(&format!(
                "{}{}",
                $crate::text!($($tt)*),
                $crate::log::left_out_note(left_out)
            ))
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_counts_what_it_leaves_out() {
        let limiter = Limiter::new();
        let start = Instant::now();
        assert_eq!(limiter.pass_at(start), Some(0));
        assert_eq!(limiter.pass_at(start + Duration::from_secs(1)), None);
        assert_eq!(limiter.pass_at(start + Duration::from_secs(9)), None);
        assert_eq!(limiter.pass_at(start + Limiter::INTERVAL), Some(2));
        assert_eq!(limiter.pass_at(start + Limiter::INTERVAL * 2), Some(0));
    }

    #[test]
    fn a_full_log_is_set_aside_and_a_new_one_started() {
        let dir = std::env::temp_dir().join(format!("win-mmproxy-log-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("win-mmproxy.log");
        let mut log = LogFile::open(&path).unwrap();
        log.write_line("first");
        log.size = MAX_LOG_BYTES;
        log.write_line("second");
        let old = std::fs::read_to_string(dir.join("win-mmproxy.old.log")).unwrap();
        assert_eq!(old, "first\n");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "second\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
