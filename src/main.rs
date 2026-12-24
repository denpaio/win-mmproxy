mod cidr;
mod config;
#[cfg(windows)]
mod divert;
// Only Windows has the firewall it reads; elsewhere the tests alone use it.
#[cfg_attr(not(windows), allow(dead_code))]
mod firewall;
#[cfg(test)]
mod fuzz;
mod log;
mod nat;
mod platform;
mod proxy;
mod proxy_protocol;
#[cfg(windows)]
mod service;

use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use tokio::net::{TcpListener, TcpSocket};

use crate::config::Config;
use crate::log::Language;
use crate::nat::NatTable;
use crate::proxy::Proxy;

const VERSION: &str = env!("CARGO_PKG_VERSION");

enum Command {
    Run,
    #[cfg(windows)]
    Service,
    #[cfg(windows)]
    Install,
    #[cfg(windows)]
    Uninstall,
    Version,
    Help,
}

fn main() -> ExitCode {
    platform::prepare_console();
    log::set_language(platform::system_language());

    let mut command = Command::Run;
    let mut config_path = platform::program_dir().join(config::FILE_NAME);
    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            #[cfg(windows)]
            service::RUN_ARGUMENT => command = Command::Service,
            #[cfg(windows)]
            "install" => command = Command::Install,
            #[cfg(windows)]
            "uninstall" => command = Command::Uninstall,
            "--version" | "-V" => command = Command::Version,
            "--help" | "-h" | "help" | "/?" => command = Command::Help,
            "--config" => match arguments.next() {
                Some(path) => config_path = absolute(PathBuf::from(path)),
                None => return usage_error(),
            },
            _ => return usage_error(),
        }
    }

    let result = match command {
        Command::Run => run_in_console(&config_path),
        #[cfg(windows)]
        Command::Service => {
            let _ = log::log_to_file(&platform::program_dir().join("win-mmproxy.log"));
            service::dispatch(config_path)
        }
        #[cfg(windows)]
        Command::Install => {
            // Fail here, in front of the user, rather than inside a service nobody is watching.
            load_config(&config_path).and_then(|_| service::install(&config_path))
        }
        #[cfg(windows)]
        Command::Uninstall => service::uninstall(),
        Command::Version => {
            println!("win-mmproxy {VERSION}");
            Ok(())
        }
        Command::Help => {
            println!("{}", help());
            Ok(())
        }
    };
    let exit_code = match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            // Empty when the failure has already been shown.
            if !message.is_empty() {
                log::write_line(&message);
            }
            ExitCode::FAILURE
        }
    };
    log::flush();
    exit_code
}

fn usage_error() -> ExitCode {
    eprintln!("{}", help());
    ExitCode::from(2)
}

fn help() -> String {
    text!(
        "win-mmproxy {}\n\
         A PROXY protocol gateway for Windows that preserves the real client IP\n\n\
         Usage:\n  \
         win-mmproxy                 run in this window\n  \
         win-mmproxy install         install as a Windows service that starts with Windows\n  \
         win-mmproxy uninstall       remove the service\n  \
         win-mmproxy --version       print the version\n\n\
         Options:\n  \
         --config <file>             settings file (default: win-mmproxy.toml next to the program)",
        "win-mmproxy {}\n\
         讓 Windows 上的伺服器看到用戶端真實 IP 的 PROXY protocol 閘道\n\n\
         用法：\n  \
         win-mmproxy                 在這個視窗中執行\n  \
         win-mmproxy install         安裝成隨 Windows 開機啟動的服務\n  \
         win-mmproxy uninstall       移除服務\n  \
         win-mmproxy --version       顯示版本\n\n\
         選項：\n  \
         --config <檔案>             設定檔（預設是程式旁邊的 win-mmproxy.toml）",
        "win-mmproxy {}\n\
         Windows 上のサーバーにクライアントの実 IP を見せる PROXY protocol ゲートウェイ\n\n\
         使い方：\n  \
         win-mmproxy                 このウィンドウで実行します\n  \
         win-mmproxy install         Windows と一緒に起動するサービスとして登録します\n  \
         win-mmproxy uninstall       サービスを削除します\n  \
         win-mmproxy --version       バージョンを表示します\n\n\
         オプション：\n  \
         --config <ファイル>         設定ファイル（既定はプログラムと同じフォルダーの win-mmproxy.toml）",
        VERSION
    )
}

fn absolute(path: PathBuf) -> PathBuf {
    std::path::absolute(&path).unwrap_or(path)
}

/// Runs until Ctrl+C. A window opened by double-click closes with the process,
/// so there a failure's message is held on screen until Enter is pressed. Run
/// from a prompt, a batch file or a scheduled task, it just exits.
fn run_in_console(config_path: &Path) -> Result<(), String> {
    let result = load_config(config_path).and_then(|config| {
        run(
            config,
            text!(
                "Press Ctrl+C to stop.",
                "按 Ctrl+C 停止。",
                "Ctrl+C で停止します。"
            ),
            || {},
            platform::stop_requested(),
        )
    });
    if let Err(message) = &result {
        log::write_line(message);
        log::flush();
        if platform::owns_console() {
            println!(
                "{}",
                text!(
                    "Press Enter to close.",
                    "按 Enter 鍵關閉視窗。",
                    "Enter キーを押すとウィンドウを閉じます。"
                )
            );
            let _ = std::io::stdin().read_line(&mut String::new());
        }
        return Err(String::new());
    }
    result
}

/// Reads the settings file, writing a template in its place if there is none.
pub fn load_config(path: &Path) -> Result<Config, String> {
    let source = match std::fs::read_to_string(path) {
        Ok(source) => source,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let template = match log::language() {
                Language::English => config::TEMPLATE_EN,
                Language::TraditionalChinese => config::TEMPLATE_ZH,
                Language::Japanese => config::TEMPLATE_JA,
            };
            return Err(match std::fs::write(path, template) {
                Ok(()) => text!(
                    "No settings file was found, so one was created:\n  {}\nOpen it with Notepad, \
                     fill in trusted_proxies and a [[forward]] block, then start this program again.",
                    "找不到設定檔，已經建立一份：\n  {}\n請用記事本打開它，填好 trusted_proxies 與 [[forward]] 區塊，再重新啟動本程式。",
                    "設定ファイルが見つからなかったため、作成しました：\n  {}\nメモ帳で開き、trusted_proxies と [[forward]] ブロックを書いてから、このプログラムをもう一度起動してください。",
                    path.display()
                ),
                Err(write_error) => text!(
                    "No settings file was found at {}, and one could not be created: {}.",
                    "在 {} 找不到設定檔，也無法建立：{}。",
                    "{} に設定ファイルが見つからず、作成もできませんでした：{}。",
                    path.display(),
                    write_error
                ),
            });
        }
        Err(error) => {
            return Err(text!(
                "Cannot read {}: {}.",
                "無法讀取 {}：{}。",
                "{} を読み込めません：{}。",
                path.display(),
                error
            ));
        }
    };
    // Strip the byte order mark Notepad may add.
    let config = config::parse(source.trim_start_matches('\u{feff}')).map_err(|error| {
        // The language the file asks for is unknown until it parses, so the
        // error is shown in the system's.
        format!("{}\n  {}", error, path.display())
    })?;
    if let Some(language) = config.language {
        log::set_language(language);
    }
    Ok(config)
}

/// Serves until `stop` completes. `how_to_stop` ends the line that announces
/// the program is up; `ready` is called once it is.
pub fn run(
    config: Config,
    how_to_stop: String,
    ready: impl FnOnce(),
    stop: impl Future<Output = ()>,
) -> Result<(), String> {
    platform::ensure_ordinary_priority();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        say!(
            "win-mmproxy {} starting.",
            "win-mmproxy {} 啟動中。",
            "win-mmproxy {} を起動しています。",
            VERSION
        );

        // Read before listening: that is what makes Windows ask about the
        // program and write new rules.
        #[cfg(windows)]
        let firewall_blocked_at_start = firewall_blocks().unwrap_or(false);

        let mut listeners = Vec::new();
        let mut ipv4_only = false;
        for forward in &config.forwards {
            let in_use = |error: std::io::Error| {
                text!(
                    "Cannot listen on port {}: {}. Is another program, or another copy of this \
                     one, already using it?",
                    "無法監聽 port {}：{}。是不是有其他程式、或本程式的另一份已經佔用它？",
                    "ポート {} で待ち受けできません：{}。ほかのプログラムか、このプログラムがもう 1 つ起動していて、このポートを使っていませんか？",
                    forward.listen,
                    error
                )
            };
            let mut sockets =
                vec![listen((Ipv4Addr::UNSPECIFIED, forward.listen).into()).map_err(in_use)?];
            // A proxy may connect over either family. A machine with IPv6
            // turned off cannot open the second socket and does not need it.
            match listen((Ipv6Addr::UNSPECIFIED, forward.listen).into()) {
                Ok(socket) => sockets.push(socket),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                    return Err(in_use(error));
                }
                Err(_) => ipv4_only = true,
            }
            listeners.push((sockets, *forward));
        }
        if ipv4_only {
            say!(
                "IPv6 is not available on this machine: proxies can connect over IPv4 only.",
                "這台主機沒有啟用 IPv6：代理伺服器只能用 IPv4 連進來。",
                "このマシンでは IPv6 が使えません。プロキシは IPv4 でのみ接続できます。"
            );
        }

        let nat = Arc::new(NatTable::new());
        start_translation(&config, &nat)?;

        let proxy = Proxy::new(config, nat);
        for (sockets, forward) in listeners {
            if forward.ipv6_support {
                say!(
                    "Listening on port {}, forwarding to port {}, IPv6 support on.",
                    "監聽 port {}，轉送到 port {}，已啟用 IPv6 支援。",
                    "ポート {} で待ち受け、ポート {} に転送します。IPv6 サポートは有効です。",
                    forward.listen,
                    forward.target
                );
            } else {
                say!(
                    "Listening on port {}, forwarding to port {}.",
                    "監聽 port {}，轉送到 port {}。",
                    "ポート {} で待ち受け、ポート {} に転送します。",
                    forward.listen,
                    forward.target
                );
            }
            tokio::spawn(Arc::clone(&proxy).serve(sockets, forward));
        }
        if proxy::primary_ipv4().is_none() {
            let any_ipv6_support = proxy.config().forwards.iter().any(|f| f.ipv6_support);
            log::write_line(&proxy::without_ipv4_route_notice(any_ipv6_support));
        }
        let running = text!(
            "Running. Accepting PROXY protocol connections from {} trusted source(s).",
            "執行中。接受來自 {} 個信任來源的 PROXY protocol 連線。",
            "実行中です。信頼する接続元 {} 件からの PROXY protocol 接続を受け付けます。",
            proxy.config().trusted_proxies.len()
        );
        log::write_line(format!("{running} {how_to_stop}").trim_end());
        ready();
        #[cfg(windows)]
        tokio::spawn(watch_firewall(firewall_blocked_at_start));

        stop.await;
        say!("Stopping.", "正在停止。", "停止しています。");
        proxy.stop().await;
        Ok(())
    })
}

/// How often the firewall's rules are read again.
#[cfg(windows)]
const FIREWALL_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a block that appeared after start-up may last before it is
/// reported. Windows writes its blocking rules the moment it asks whether to
/// let the program accept connections, and replaces them once the answer is to
/// allow it: a warning printed while that question is still on the screen
/// would alarm someone about to answer it.
#[cfg(windows)]
const FIREWALL_ANSWER_TIME: std::time::Duration = std::time::Duration::from_secs(60);

/// Whether Windows Firewall has a rule that blocks this program. `None` when
/// the rules cannot be read.
#[cfg(windows)]
fn firewall_blocks() -> Option<bool> {
    let program = std::env::current_exe().ok()?;
    let profiles = firewall::filtered_profiles()?;
    let rules = firewall::stored_rules()?;
    let verdict = firewall::verdict(
        rules.iter().map(String::as_str),
        &program.to_string_lossy(),
        profiles,
    );
    Some(verdict == firewall::Verdict::Blocked)
}

/// Says when Windows Firewall blocks the program, and when it stops.
/// `blocked_at_start` is what the rules said before the program listened: a
/// block already there is left over from an earlier run, so no question is
/// pending and it is reported at once.
#[cfg(windows)]
async fn watch_firewall(blocked_at_start: bool) {
    let mut report_at = blocked_at_start.then(tokio::time::Instant::now);
    let mut reported = false;
    let mut interval = tokio::time::interval(FIREWALL_CHECK_INTERVAL);
    loop {
        interval.tick().await;
        let Some(blocked) = firewall_blocks() else {
            continue;
        };
        if !blocked {
            if reported {
                say!(
                    "Windows Firewall no longer blocks win-mmproxy.",
                    "Windows 防火牆已不再封鎖 win-mmproxy。",
                    "Windows ファイアウォールは win-mmproxy をブロックしなくなりました。"
                );
            }
            report_at = None;
            reported = false;
            continue;
        }
        let due =
            *report_at.get_or_insert_with(|| tokio::time::Instant::now() + FIREWALL_ANSWER_TIME);
        if !reported && tokio::time::Instant::now() >= due {
            say!(
                "Windows Firewall is blocking win-mmproxy, so no connection can reach it. Allow \
                 win-mmproxy in Windows Firewall.",
                "Windows 防火牆正在封鎖 win-mmproxy，所有連線都進不來。請在 Windows 防火牆允許 win-mmproxy。",
                "Windows ファイアウォールが win-mmproxy をブロックしているため、接続が届きません。Windows ファイアウォールで win-mmproxy を許可してください。"
            );
            reported = true;
        }
    }
}

/// How many connections may wait to be accepted. The default of 128 is fewer
/// than the clients a proxy reconnects at once after an interruption; those
/// beyond it are dropped and retried seconds later. Twice the largest burst
/// tested.
const ACCEPT_BACKLOG: i32 = 4096;

fn listen(address: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = if address.is_ipv6() {
        let socket = TcpSocket::new_v6()?;
        // The IPv4 socket has the port already; this one takes IPv6 alone.
        socket2::SockRef::from(&socket).set_only_v6(true)?;
        socket
    } else {
        TcpSocket::new_v4()?
    };
    socket.bind(address)?;
    let listener = socket.listen(ACCEPT_BACKLOG as u32)?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::listen;
        // Windows caps a plain backlog at 200 and takes a larger one only as a
        // negated hint (`SOMAXCONN_HINT`); listening again resizes the queue.
        unsafe { listen(listener.as_raw_socket() as _, -ACCEPT_BACKLOG) };
    }
    Ok(listener)
}

#[cfg(windows)]
fn start_translation(config: &Config, nat: &Arc<NatTable>) -> Result<(), String> {
    let mut target_ports: Vec<u16> = config.forwards.iter().map(|f| f.target).collect();
    target_ports.sort_unstable();
    target_ports.dedup();
    let ipv6 = config.forwards.iter().any(|f| f.ipv6_support);
    divert::start(
        &platform::program_dir(),
        &target_ports,
        ipv6,
        Arc::clone(nat),
    )
    .map_err(|e| e.to_string())
}

/// Only Windows has WinDivert. Elsewhere the relay still works, which is what
/// the tests exercise, but the server sees this machine as the peer.
#[cfg(not(windows))]
fn start_translation(_config: &Config, _nat: &Arc<NatTable>) -> Result<(), String> {
    say!(
        "Not running on Windows: connections are relayed, but the server will not see the \
         clients' addresses.",
        "目前不是在 Windows 上執行：連線會照常轉送，但伺服器看不到用戶端的位址。",
        "Windows 上で実行されていません。接続は中継されますが、サーバーにはクライアントのアドレスが見えません。"
    );
    Ok(())
}
