use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use serde::Deserialize;

use crate::cidr::{Cidr, Cidr4};
use crate::log::Language;
use crate::text;

pub const FILE_NAME: &str = "win-mmproxy.toml";
pub const TEMPLATE_EN: &str = include_str!("templates/win-mmproxy.en.toml");
pub const TEMPLATE_ZH: &str = include_str!("templates/win-mmproxy.zh-Hant.toml");
pub const TEMPLATE_JA: &str = include_str!("templates/win-mmproxy.ja.toml");

/// Carrier-grade NAT space: no client reaches a server from it over the
/// internet, so a fallback address taken from it cannot be mistaken for a real client.
const DEFAULT_IPV6_FALLBACK: &str = "100.64.0.0/10";
/// Measured against a server with the default accept queue of 200 on Windows
/// Server 2019 and 2025 with Windows Firewall on: at this rate a burst of 1,000
/// simultaneous clients is handed over without a single dropped SYN.
const DEFAULT_CONNECTIONS_PER_SECOND: u32 = 250;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forward {
    /// The port this program listens on.
    pub listen: u16,
    /// The server's port.
    pub target: u16,
    /// Whether the server accepts IPv6 connections on that port, so an
    /// IPv6 client can be shown under its own address.
    pub ipv6_support: bool,
}

#[derive(Debug)]
pub struct Config {
    /// `None` follows the system's display language.
    pub language: Option<Language>,
    pub trusted_proxies: Vec<Cidr>,
    pub ipv6_fallback: Cidr4,
    pub header_timeout: Duration,
    pub log_connections: bool,
    /// The most new connections handed to the server each second.
    pub connections_per_second: u32,
    pub forwards: Vec<Forward>,
}

impl Config {
    pub fn is_trusted(&self, peer: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|net| net.contains(peer))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    language: Option<String>,
    trusted_proxies: Option<Vec<String>>,
    ipv6_fallback: Option<String>,
    header_timeout_seconds: Option<u64>,
    log_connections: Option<bool>,
    connections_per_second: Option<u32>,
    forward: Option<Vec<RawForward>>,
}

/// Read as wide integers so that an out-of-range port gets this program's own
/// message instead of the parser's.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawForward {
    listen: Option<i64>,
    target: Option<i64>,
    ipv6_support: Option<bool>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    Syntax(String),
    UnknownSetting(String),
    MisplacedSetting(String),
    UnknownForwardSetting(String),
    Language(String),
    NoTrustedProxies,
    TrustedProxy(String),
    Ipv6Fallback(String),
    HeaderTimeout,
    ConnectionsPerSecond,
    NoForward,
    ForwardIncomplete,
    Port(i64),
    SamePort(u16),
    DuplicateListen(u16),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Syntax(detail) => text!(
                "The settings file has a mistake:\n{}",
                "設定檔的格式有誤：\n{}",
                "設定ファイルの書式に誤りがあります：\n{}",
                detail
            ),
            Self::UnknownSetting(name) => text!(
                "\"{}\" is not a setting of this program. Check its spelling.",
                "本程式沒有 \"{}\" 這個設定，請檢查拼字。",
                "\"{}\" という設定はこのプログラムにありません。綴りを確認してください。",
                name
            ),
            Self::MisplacedSetting(name) => text!(
                "\"{}\" is written below a [[forward]] line, so it is read as part of that \
                 block. Move it above the first [[forward]].",
                "\"{}\" 寫在 [[forward]] 的下面，會被當成那個區塊的內容。請把它移到第一個 [[forward]] 的上面。",
                "\"{}\" が [[forward]] の行より下に書かれているため、そのブロックの内容として読み込まれます。最初の [[forward]] より上に移してください。",
                name
            ),
            Self::UnknownForwardSetting(name) => text!(
                "A [[forward]] block contains \"{}\". It takes only \"listen\", \"target\" and \"ipv6_support\".",
                "有一個 [[forward]] 區塊寫了 \"{}\"。區塊裡只能有 \"listen\"、\"target\" 與 \"ipv6_support\"。",
                "[[forward]] ブロックに \"{}\" が書かれています。ブロックに書けるのは \"listen\"、\"target\"、\"ipv6_support\" だけです。",
                name
            ),
            Self::Language(value) => text!(
                "language = \"{}\" is not supported. Use \"auto\", \"en\", \"zh-Hant\" or \"ja\".",
                "language = \"{}\" 不支援，請填 \"auto\"、\"en\"、\"zh-Hant\" 或 \"ja\"。",
                "language = \"{}\" には対応していません。\"auto\"、\"en\"、\"zh-Hant\"、\"ja\" のいずれかを指定してください。",
                value
            ),
            Self::NoTrustedProxies => text!(
                "trusted_proxies is empty. List the addresses of the proxies that connect to this \
                 machine; without it anyone could forge a client's address.",
                "trusted_proxies 是空的。請填入會連到這台主機的代理伺服器位址；不填的話任何人都能偽造用戶端的位址。",
                "trusted_proxies が空です。このマシンに接続するプロキシのアドレスを書いてください。空のままでは、誰でもクライアントのアドレスを偽装できます。"
            ),
            Self::TrustedProxy(value) => text!(
                "trusted_proxies contains \"{}\", which is not an address or a network such as \
                 203.0.113.0/24.",
                "trusted_proxies 裡的 \"{}\" 不是位址，也不是 203.0.113.0/24 這種網段寫法。",
                "trusted_proxies の \"{}\" は、アドレスでも 203.0.113.0/24 のようなネットワークでもありません。",
                value
            ),
            Self::Ipv6Fallback(value) => text!(
                "ipv6_fallback = \"{}\" is not an IPv4 network of /30 or larger, such as 100.64.0.0/10.",
                "ipv6_fallback = \"{}\" 不是 /30 以上的 IPv4 網段，寫法例如 100.64.0.0/10。",
                "ipv6_fallback = \"{}\" は /30 以上の IPv4 ネットワークではありません。100.64.0.0/10 のように書いてください。",
                value
            ),
            Self::HeaderTimeout => text!(
                "header_timeout_seconds must be between 1 and 60.",
                "header_timeout_seconds 必須介於 1 到 60 之間。",
                "header_timeout_seconds は 1 から 60 の間で指定してください。"
            ),
            Self::ConnectionsPerSecond => text!(
                "connections_per_second must be between 1 and 10000.",
                "connections_per_second 必須介於 1 到 10000 之間。",
                "connections_per_second は 1 から 10000 の間で指定してください。"
            ),
            Self::NoForward => text!(
                "There is no [[forward]] block. Add one with two lines: \"listen = 8443\", the \
                 port this program listens on, and \"target = 443\", the server's port.",
                "沒有任何 [[forward]] 區塊。請加上一個，裡面寫兩行：\"listen = 8443\" 是本程式監聽的 port，\"target = 443\" 是伺服器的 port。",
                "[[forward]] ブロックがありません。1 つ追加し、2 行書いてください：\"listen = 8443\" はこのプログラムが待ち受けるポート、\"target = 443\" はサーバーのポートです。"
            ),
            Self::ForwardIncomplete => text!(
                "A [[forward]] block needs both \"listen\" and \"target\".",
                "每個 [[forward]] 區塊都要有 \"listen\" 與 \"target\" 兩行。",
                "[[forward]] ブロックには \"listen\" と \"target\" の両方が必要です。"
            ),
            Self::Port(value) => text!(
                "A [[forward]] block has {}, which is not a port between 1 and 65535.",
                "有一個 [[forward]] 區塊填了 {}，這不是 1 到 65535 之間的 port。",
                "[[forward]] ブロックに {} が書かれていますが、1 から 65535 の間のポートではありません。",
                value
            ),
            Self::SamePort(port) => text!(
                "A [[forward]] block has {} as both listen and target. This program and the \
                 server cannot listen on the same port.",
                "有一個 [[forward]] 區塊的 listen 與 target 都是 {}。本程式與伺服器不能監聽同一個 port。",
                "[[forward]] ブロックの listen と target がどちらも {} です。このプログラムとサーバーは同じポートで待ち受けられません。",
                port
            ),
            Self::DuplicateListen(port) => text!(
                "Two [[forward]] blocks have listen = {}. Each needs its own port.",
                "有兩個 [[forward]] 區塊的 listen 都是 {}。每個區塊要用不同的 port。",
                "2 つの [[forward]] ブロックの listen がどちらも {} です。ブロックごとに別のポートを使ってください。",
                port
            ),
        };
        f.write_str(&message)
    }
}

const SETTINGS: [&str; 7] = [
    "language",
    "trusted_proxies",
    "ipv6_fallback",
    "header_timeout_seconds",
    "log_connections",
    "connections_per_second",
    "forward",
];
const FORWARD_SETTINGS: [&str; 3] = ["listen", "target", "ipv6_support"];

/// Names the setting the file gets wrong, where the parser would only say
/// which names it expected.
fn check_names(table: &toml::Table) -> Result<(), ConfigError> {
    if let Some(name) = table.keys().find(|k| !SETTINGS.contains(&k.as_str())) {
        return Err(ConfigError::UnknownSetting(name.clone()));
    }
    let blocks = table.get("forward").and_then(toml::Value::as_array);
    for block in blocks.into_iter().flatten() {
        let mut names = block.as_table().into_iter().flat_map(toml::Table::keys);
        if let Some(name) = names.find(|k| !FORWARD_SETTINGS.contains(&k.as_str())) {
            // TOML reads every line after a [[forward]] header as part of that block.
            return Err(if SETTINGS.contains(&name.as_str()) {
                ConfigError::MisplacedSetting(name.clone())
            } else {
                ConfigError::UnknownForwardSetting(name.clone())
            });
        }
    }
    Ok(())
}

pub fn parse(source: &str) -> Result<Config, ConfigError> {
    let syntax = |e: toml::de::Error| ConfigError::Syntax(e.to_string());
    let table: toml::Table = toml::from_str(source).map_err(syntax)?;
    check_names(&table)?;
    let raw: Raw = table.try_into().map_err(syntax)?;

    let language = match raw
        .language
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("auto") => None,
        Some("en") => Some(Language::English),
        Some("zh-hant") => Some(Language::TraditionalChinese),
        Some("ja") => Some(Language::Japanese),
        Some(_) => return Err(ConfigError::Language(raw.language.unwrap_or_default())),
    };

    let trusted_proxies = raw
        .trusted_proxies
        .unwrap_or_default()
        .iter()
        .map(|s| s.parse().map_err(|_| ConfigError::TrustedProxy(s.clone())))
        .collect::<Result<Vec<Cidr>, _>>()?;
    if trusted_proxies.is_empty() {
        return Err(ConfigError::NoTrustedProxies);
    }

    let pool = raw
        .ipv6_fallback
        .as_deref()
        .unwrap_or(DEFAULT_IPV6_FALLBACK);
    let ipv6_fallback: Cidr4 = pool
        .parse()
        .ok()
        .filter(|p: &Cidr4| p.prefix <= 30)
        .ok_or_else(|| ConfigError::Ipv6Fallback(pool.to_string()))?;

    let header_timeout = raw.header_timeout_seconds.unwrap_or(5);
    if !(1..=60).contains(&header_timeout) {
        return Err(ConfigError::HeaderTimeout);
    }

    let connections_per_second = raw
        .connections_per_second
        .unwrap_or(DEFAULT_CONNECTIONS_PER_SECOND);
    if !(1..=10_000).contains(&connections_per_second) {
        return Err(ConfigError::ConnectionsPerSecond);
    }

    let port = |value: i64| {
        u16::try_from(value)
            .ok()
            .filter(|p| *p != 0)
            .ok_or(ConfigError::Port(value))
    };
    let mut forwards: Vec<Forward> = Vec::new();
    for raw in raw.forward.unwrap_or_default() {
        let (Some(listen), Some(target)) = (raw.listen, raw.target) else {
            return Err(ConfigError::ForwardIncomplete);
        };
        let (listen, target) = (port(listen)?, port(target)?);
        if listen == target {
            return Err(ConfigError::SamePort(listen));
        }
        if forwards.iter().any(|f| f.listen == listen) {
            return Err(ConfigError::DuplicateListen(listen));
        }
        forwards.push(Forward {
            listen,
            target,
            ipv6_support: raw.ipv6_support.unwrap_or(false),
        });
    }
    if forwards.is_empty() {
        return Err(ConfigError::NoForward);
    }

    Ok(Config {
        language,
        trusted_proxies,
        ipv6_fallback,
        header_timeout: Duration::from_secs(header_timeout),
        log_connections: raw.log_connections.unwrap_or(true),
        connections_per_second,
        forwards,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str =
        "trusted_proxies = [\"203.0.113.0/24\"]\n[[forward]]\nlisten = 8443\ntarget = 443\n";

    #[test]
    fn minimal_file_gets_the_defaults() {
        let config = parse(MINIMAL).unwrap();
        assert_eq!(config.language, None);
        assert_eq!(
            config.forwards,
            [Forward {
                listen: 8443,
                target: 443,
                ipv6_support: false
            }]
        );
        assert_eq!(config.header_timeout, Duration::from_secs(5));
        assert!(config.log_connections);
        assert_eq!(
            config.connections_per_second,
            DEFAULT_CONNECTIONS_PER_SECOND
        );
        assert_eq!(config.ipv6_fallback, DEFAULT_IPV6_FALLBACK.parse().unwrap());
        assert!(config.is_trusted("203.0.113.9".parse().unwrap()));
        assert!(!config.is_trusted("198.51.100.1".parse().unwrap()));
    }

    #[test]
    fn every_setting_is_read() {
        let config = parse(
            "language = \"zh-Hant\"\n\
             trusted_proxies = [\"203.0.113.7\", \"2001:db8::/32\"]\n\
             ipv6_fallback = \"198.18.0.0/15\"\n\
             header_timeout_seconds = 10\n\
             log_connections = false\n\
             connections_per_second = 50\n\
             [[forward]]\nlisten = 8443\ntarget = 443\n[[forward]]\nlisten = 16900\ntarget = 6900\nipv6_support = true\n",
        )
        .unwrap();
        assert_eq!(config.language, Some(Language::TraditionalChinese));
        assert_eq!(config.forwards.len(), 2);
        assert!(!config.forwards[0].ipv6_support);
        assert!(config.forwards[1].ipv6_support);
        assert_eq!(config.header_timeout, Duration::from_secs(10));
        assert!(!config.log_connections);
        assert_eq!(config.connections_per_second, 50);
        assert!(config.is_trusted("2001:db8:5::1".parse().unwrap()));
    }

    #[test]
    fn missing_trusted_proxies_is_refused() {
        assert_eq!(
            parse("[[forward]]\nlisten = 8443\ntarget = 443\n").unwrap_err(),
            ConfigError::NoTrustedProxies
        );
        assert_eq!(
            parse("trusted_proxies = []\n[[forward]]\nlisten = 8443\ntarget = 443\n").unwrap_err(),
            ConfigError::NoTrustedProxies
        );
    }

    #[test]
    fn missing_forward_is_refused() {
        assert_eq!(
            parse("trusted_proxies = [\"203.0.113.7\"]\n").unwrap_err(),
            ConfigError::NoForward
        );
    }

    #[test]
    fn bad_values_are_named() {
        let with = |extra: &str, forward: &str| {
            parse(&format!(
                "trusted_proxies = [\"203.0.113.7\"]\n{extra}\n[[forward]]\n{forward}\n"
            ))
            .unwrap_err()
        };
        let good = "listen = 8443\ntarget = 443";
        assert_eq!(
            with("language = \"fr\"", good),
            ConfigError::Language("fr".into())
        );
        // Traditional Chinese is named by its script alone; the region tag
        // is not a second spelling of it.
        assert_eq!(
            with("language = \"zh-TW\"", good),
            ConfigError::Language("zh-TW".into())
        );
        assert_eq!(
            with("ipv6_fallback = \"100.64.0.1/32\"", good),
            ConfigError::Ipv6Fallback("100.64.0.1/32".into())
        );
        assert_eq!(
            with("header_timeout_seconds = 0", good),
            ConfigError::HeaderTimeout
        );
        assert_eq!(
            with("connections_per_second = 0", good),
            ConfigError::ConnectionsPerSecond
        );
        assert_eq!(
            with("", "listen = 70000\ntarget = 443"),
            ConfigError::Port(70000)
        );
        assert_eq!(with("", "listen = 8443\ntarget = 0"), ConfigError::Port(0));
        assert_eq!(with("", "listen = -1\ntarget = 443"), ConfigError::Port(-1));
        assert_eq!(
            with("", "listen = 443\ntarget = 443"),
            ConfigError::SamePort(443)
        );
        assert_eq!(with("", "listen = 8443"), ConfigError::ForwardIncomplete);
        assert_eq!(
            with(
                "",
                "listen = 8443\ntarget = 443\n[[forward]]\nlisten = 8443\ntarget = 6900"
            ),
            ConfigError::DuplicateListen(8443)
        );
        assert_eq!(
            parse("trusted_proxies = [\"nodes\"]\n[[forward]]\nlisten = 8443\ntarget = 443\n")
                .unwrap_err(),
            ConfigError::TrustedProxy("nodes".into())
        );
    }

    #[test]
    fn unknown_settings_and_broken_syntax_are_refused() {
        assert_eq!(
            parse(&format!("trusted_proxy = \"x\"\n{MINIMAL}")).unwrap_err(),
            ConfigError::UnknownSetting("trusted_proxy".into())
        );
        assert_eq!(
            parse(&format!("{MINIMAL}connections_per_second = 50\n")).unwrap_err(),
            ConfigError::MisplacedSetting("connections_per_second".into())
        );
        assert_eq!(
            parse(&format!("{MINIMAL}port = 1\n")).unwrap_err(),
            ConfigError::UnknownForwardSetting("port".into())
        );
        assert!(matches!(
            parse(&format!("log_connections = \"yes\"\n{MINIMAL}")).unwrap_err(),
            ConfigError::Syntax(_)
        ));
        assert!(matches!(
            parse("trusted_proxies = [").unwrap_err(),
            ConfigError::Syntax(_)
        ));
    }

    /// A template must be refused as shipped, so nobody runs with settings they
    /// never looked at, and must work once its two examples are filled in.
    #[test]
    fn templates_need_filling_in_and_then_work() {
        for template in [TEMPLATE_EN, TEMPLATE_ZH, TEMPLATE_JA] {
            assert_eq!(parse(template).unwrap_err(), ConfigError::NoTrustedProxies);
            let filled = template
                .replace(
                    "trusted_proxies = []",
                    "trusted_proxies = [\"203.0.113.0/24\"]",
                )
                .replace("# [[forward]]", "[[forward]]")
                .replace("# listen = 8443", "listen = 8443")
                .replace("# target = 443", "target = 443");
            assert_ne!(filled, template);
            let config = parse(&filled).unwrap();
            assert_eq!(config.forwards.len(), 1);
        }
    }

    #[test]
    fn a_language_is_read_whatever_its_case() {
        for (value, language) in [
            ("en", Language::English),
            ("zh-Hant", Language::TraditionalChinese),
            ("JA", Language::Japanese),
            ("ja", Language::Japanese),
        ] {
            let config = parse(&format!("language = \"{value}\"\n{MINIMAL}")).unwrap();
            assert_eq!(config.language, Some(language));
        }
    }

    #[test]
    fn every_error_has_text() {
        let errors = [
            ConfigError::Syntax("x".into()),
            ConfigError::UnknownSetting("x".into()),
            ConfigError::MisplacedSetting("x".into()),
            ConfigError::UnknownForwardSetting("x".into()),
            ConfigError::Language("x".into()),
            ConfigError::NoTrustedProxies,
            ConfigError::TrustedProxy("x".into()),
            ConfigError::Ipv6Fallback("x".into()),
            ConfigError::HeaderTimeout,
            ConfigError::ConnectionsPerSecond,
            ConfigError::NoForward,
            ConfigError::ForwardIncomplete,
            ConfigError::Port(0),
            ConfigError::SamePort(1),
            ConfigError::DuplicateListen(1),
        ];
        for error in errors {
            assert!(!error.to_string().is_empty());
        }
    }
}
