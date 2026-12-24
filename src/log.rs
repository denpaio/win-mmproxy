//! Console and file output, in English, Traditional Chinese or Japanese.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

static LANGUAGE: AtomicU8 = AtomicU8::new(Language::English as u8);
static WRITER: OnceLock<Writer> = OnceLock::new();

/// How many lines may wait to be shown. A console that is scrolled or has text
/// selected accepts no output until its user lets go, and a log file sits on a
/// disk that can stall.
const QUEUE_LINES: usize = 4096;
/// How long [`flush`] waits for a console that accepts no output.
const FLUSH_WAIT: Duration = Duration::from_secs(1);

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

/// Writes lines out on a thread of its own, so that output nobody is taking
/// holds up neither the relaying nor the packets being translated.
struct Writer {
    queue: SyncSender<Message>,
    /// Lines that found the queue full since the last one that did not.
    left_out: AtomicU64,
}

enum Message {
    Line(String),
    File(LogFile),
    Flush(SyncSender<()>),
}

impl Writer {
    fn start(show: impl FnMut(&str) + Send + 'static) -> Self {
        let (queue, messages) = sync_channel(QUEUE_LINES);
        std::thread::Builder::new()
            .name("log".to_string())
            .spawn(move || write_out(&messages, show))
            .expect("spawning the log thread");
        Self {
            queue,
            left_out: AtomicU64::new(0),
        }
    }

    fn line(&self, message: &str) {
        let now = crate::platform::local_timestamp();
        let left_out = self.left_out.swap(0, Ordering::Relaxed);
        let line = if left_out == 0 {
            format!("[{now}] {message}")
        } else {
            format!("[{now}] {}\n[{now}] {message}", queue_full_note(left_out))
        };
        if self.queue.try_send(Message::Line(line)).is_err() {
            self.left_out.fetch_add(left_out + 1, Ordering::Relaxed);
        }
    }

    fn flush(&self) {
        let deadline = Instant::now() + FLUSH_WAIT;
        let (done, written) = sync_channel(1);
        // A full queue is worth waiting for: it empties once the console takes
        // output again.
        while self.queue.try_send(Message::Flush(done.clone())).is_err() {
            if Instant::now() >= deadline {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = written.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    }
}

fn write_out(messages: &Receiver<Message>, mut show: impl FnMut(&str)) {
    let mut file: Option<LogFile> = None;
    for message in messages {
        match message {
            Message::Line(line) => {
                if let Some(file) = &mut file {
                    file.write_line(&line);
                }
                show(&line);
            }
            Message::File(opened) => file = Some(opened),
            Message::Flush(done) => {
                let _ = done.send(());
            }
        }
    }
}

/// Unlike `println!`, does not panic when whatever was reading the output is gone.
fn show_on_console(line: &str) {
    let _ = writeln!(std::io::stdout(), "{line}");
}

fn writer() -> &'static Writer {
    WRITER.get_or_init(|| Writer::start(show_on_console))
}

/// Also appends every line to `path`; a service has no console to show them on.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn log_to_file(path: &Path) -> std::io::Result<()> {
    let file = LogFile::open(path)?;
    let _ = writer().queue.send(Message::File(file));
    Ok(())
}

pub fn write_line(message: &str) {
    writer().line(message);
}

/// Waits until the lines so far are written, for the moment before the process
/// ends or says something past the log.
pub fn flush() {
    if let Some(writer) = WRITER.get() {
        writer.flush();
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

/// Stands where lines are missing because the queue was full.
fn queue_full_note(count: u64) -> String {
    crate::text!(
        "{} lines were not shown: the window or the disk took no output for a while.",
        "有 {} 行訊息沒有顯示：視窗或磁碟有一段時間無法寫入。",
        "{} 行のメッセージを表示していません：ウィンドウまたはディスクにしばらく書き込めませんでした。",
        count
    )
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
    fn output_nobody_takes_holds_up_no_caller() {
        let (shown, lines) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let writer = Writer::start(move |line| {
            // Blocks at the first line, as a paused console does.
            let _ = released.recv();
            let _ = shown.send(line.to_string());
        });
        let writer = std::sync::Arc::new(writer);
        let (done, finished) = std::sync::mpsc::channel();
        let caller = std::sync::Arc::clone(&writer);
        std::thread::spawn(move || {
            for i in 0..QUEUE_LINES + 100 {
                caller.line(&format!("line {i}"));
            }
            let _ = done.send(());
        });
        finished
            .recv_timeout(Duration::from_secs(5))
            .expect("a caller was held up");

        // The console takes output again: nothing queued is lost, and the next
        // line says how many were.
        drop(release);
        writer.flush();
        writer.line("after");
        writer.flush();
        let lines: Vec<String> = lines.try_iter().collect();
        let queued = lines.len() - 1;
        assert!((QUEUE_LINES..=QUEUE_LINES + 1).contains(&queued));
        let last = lines.last().unwrap();
        let left_out = QUEUE_LINES + 100 - queued;
        assert!(last.contains(&left_out.to_string()), "{last}");
        assert!(last.ends_with("after"));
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
