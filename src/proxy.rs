//! Accepts connections from the proxies, reads the PROXY protocol header and
//! relays the rest to the server over a connection the NAT table rewrites.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;

use crate::cidr::{canonical, map_ipv6};
use crate::config::{Config, Forward};
use crate::log::Limiter;
use crate::nat::{NatTable, Registration};
use crate::proxy_protocol::{self, Parsed};
use crate::{say, say_limited, text};

/// Long enough for the system to retransmit a lost SYN twice: Windows Server
/// 2019 waits 3 seconds before the first retry and 6 before the second.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a finished connection stays in the NAT table, so the last packets
/// of its teardown are still translated.
const TEARDOWN_GRACE: Duration = Duration::from_secs(5);
const BIND_ATTEMPTS: usize = 8;
/// A proxy that lost power or its network says no goodbye, and a connection
/// with nothing to send never notices. Probing an idle one finds out within
/// about three minutes; until then the server counts its client as connected.
const KEEPALIVE: socket2::TcpKeepalive = socket2::TcpKeepalive::new()
    .with_time(Duration::from_secs(60))
    .with_interval(Duration::from_secs(10));
/// When the program stops, how long the relays get to close their connections,
/// and then how long the packets that close them get to be translated.
const CLOSE_WAIT: Duration = Duration::from_secs(1);
const LAST_PACKETS: Duration = Duration::from_secs(1);
/// The longest [`Proxy::stop`] takes.
#[cfg_attr(not(windows), allow(dead_code))]
pub const STOP_WAIT: Duration = Duration::from_secs(3);

static UNTRUSTED: Limiter = Limiter::new();
static NO_HEADER: Limiter = Limiter::new();
static NO_IPV6_ROUTE: Limiter = Limiter::new();
static TOO_MANY: Limiter = Limiter::new();
static UNREACHABLE: Limiter = Limiter::new();
static NO_LOCAL_PORT: Limiter = Limiter::new();
static IPV6_FAILED: Limiter = Limiter::new();

/// After a failed IPv6 connection to a server, how long IPv6 clients get
/// a fallback address before IPv6 is tried again: a server that does not answer costs
/// each attempt [`CONNECT_TIMEOUT`], which one client a minute can bear.
const IPV6_SUSPENSION: Duration = Duration::from_secs(60);

pub struct Proxy {
    config: Config,
    nat: Arc<NatTable>,
    /// Set by a failed IPv6 connection to the server on that target port:
    /// until then its IPv6 clients get a fallback address.
    ipv6_resumes: std::sync::Mutex<HashMap<u16, std::time::Instant>>,
    /// Turns true when the program stops. Every relay holds a receiver until
    /// it has closed its connections.
    stopping: watch::Sender<bool>,
}

/// The client a connection is for, as the server is to see it.
#[derive(Clone, Copy)]
struct Client {
    shown: IpAddr,
    /// The IPv6 address `shown` stands in for, when it is a fallback address.
    fallback_for: Option<Ipv6Addr>,
}

impl Proxy {
    pub fn new(config: Config, nat: Arc<NatTable>) -> Arc<Self> {
        Arc::new(Self {
            config,
            nat,
            ipv6_resumes: std::sync::Mutex::new(HashMap::new()),
            stopping: watch::Sender::new(false),
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Closes every relayed connection while its packets are still translated.
    /// Left to the end of the process, the closing packets would reach the
    /// server from an address it has no connection with, and it would go on
    /// believing that every client is there.
    pub async fn stop(&self) {
        if self.stopping.receiver_count() == 0 {
            return;
        }
        self.stopping.send_replace(true);
        let _ = timeout(CLOSE_WAIT, self.stopping.closed()).await;
        tokio::time::sleep(LAST_PACKETS).await;
    }

    /// Serves one `[[forward]]` block on every socket listening for it.
    pub async fn serve(self: Arc<Self>, listeners: Vec<TcpListener>, forward: Forward) {
        let pacer = Arc::new(Pacer::new(self.config.connections_per_second));
        for listener in listeners {
            tokio::spawn(Arc::clone(&self).accept(listener, forward, Arc::clone(&pacer)));
        }
    }

    async fn accept(self: Arc<Self>, listener: TcpListener, forward: Forward, pacer: Arc<Pacer>) {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let proxy = Arc::clone(&self);
                    let pacer = Arc::clone(&pacer);
                    tokio::spawn(async move { proxy.handle(stream, peer, forward, &pacer).await });
                }
                // That one connection was reset before it was accepted.
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                    ) => {}
                // Out of handles or memory: back off instead of spinning.
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }

    async fn handle(
        &self,
        mut inbound: TcpStream,
        peer: SocketAddr,
        forward: Forward,
        pacer: &Pacer,
    ) {
        let peer_ip = canonical(peer.ip());
        if !self.config.is_trusted(peer_ip) {
            say_limited!(
                UNTRUSTED,
                "Refused {} (not in trusted_proxies).",
                "已拒絕 {}（不在 trusted_proxies 內）。",
                "{} を拒否しました（trusted_proxies にありません）。",
                peer_ip
            );
            return;
        }

        let (source, leftover) = match timeout(
            self.config.header_timeout,
            read_header(&mut inbound),
        )
        .await
        {
            Ok(Ok(result)) => result,
            Ok(Err(reason)) => {
                say_limited!(
                    NO_HEADER,
                    "Closed a connection from {}: {}.",
                    "已關閉來自 {} 的連線：{}。",
                    "{} からの接続を閉じました：{}。",
                    peer_ip,
                    reason
                );
                return;
            }
            Err(_) => {
                say_limited!(
                    NO_HEADER,
                    "Closed a connection from {}: no PROXY protocol header arrived in time. Is \
                     PROXY protocol switched on at the proxy?",
                    "已關閉來自 {} 的連線：等不到 PROXY protocol 標頭。代理伺服器有開啟 PROXY protocol 嗎？",
                    "{} からの接続を閉じました：PROXY protocol ヘッダーが時間内に届きませんでした。プロキシで PROXY protocol は有効になっていますか？",
                    peer_ip
                );
                return;
            }
        };

        let source = source.map(|addr| canonical(addr.ip()));
        if let Some(named) = source
            && !is_presentable(named)
        {
            say_limited!(
                NO_HEADER,
                "Closed a connection from {}: the header names {} as the client, which no \
                 server could receive packets from.",
                "已關閉來自 {} 的連線：標頭把 {} 當成用戶端位址，伺服器不可能收到這種來源的封包。",
                "{} からの接続を閉じました：ヘッダーがクライアントとして {} を示していますが、サーバーがこの送信元からパケットを受け取ることはありません。",
                peer_ip,
                named
            );
            return;
        }

        if !pacer.wait().await {
            say_limited!(
                TOO_MANY,
                "Closed a connection for port {}: more new connections are waiting than \
                 connections_per_second can hand over in {} seconds.",
                "已關閉一條往 port {} 的連線：等待中的新連線超過 connections_per_second 在 {} 秒內能交出去的數量。",
                "ポート {} への接続を閉じました：待機中の新しい接続が、connections_per_second で {} 秒以内に渡せる数を超えています。",
                forward.target,
                Pacer::MAX_WAIT.as_secs()
            );
            return;
        }

        let mut plan = source.map(|named| self.present(named, forward));
        let (mut outbound, registration, client) = loop {
            let client = plan.map(|(client, _)| client);
            let local = plan
                .and_then(|(_, local)| local)
                .or_else(|| arrival_address(&inbound));
            let Some(local) = local else {
                say_limited!(
                    UNREACHABLE,
                    "{}",
                    "{}",
                    "{}",
                    closed_without_ipv4_route(source, peer_ip, forward.listen)
                );
                return;
            };
            // A client that is this machine itself needs no translation.
            let shown = client.map(|p| p.shown).filter(|shown| *shown != local.ip());
            let mut target = local;
            target.set_port(forward.target);
            let error = match self.connect(target, shown).await {
                Ok((outbound, registration)) => break (outbound, registration, client),
                Err(error) => error,
            };
            match client {
                _ if error.kind() == io::ErrorKind::AddrInUse => {
                    say_limited!(
                        NO_LOCAL_PORT,
                        "Closed a connection for port {}: too many connections are open, and \
                         this machine has no local port left for another.",
                        "已關閉一條往 port {} 的連線：同時開著的連線太多，這台主機已經沒有本機 port 可用。",
                        "ポート {} への接続を閉じました：開いている接続が多すぎて、このマシンに空いているローカルポートがありません。",
                        forward.target
                    );
                    return;
                }
                // The client is not turned away for it: it gets the fallback address
                // an IPv6 client has without the setting.
                Some(Client {
                    shown: IpAddr::V6(v6),
                    ..
                }) => {
                    self.ipv6_resumes
                        .lock()
                        .unwrap()
                        .insert(forward.target, std::time::Instant::now() + IPV6_SUSPENSION);
                    say_limited!(
                        IPV6_FAILED,
                        "Cannot reach the server over IPv6 at {}: {}. IPv6 support is \
                         suspended for {} seconds. If the \
                         server does not accept IPv6 connections on this port, remove \
                         \"ipv6_support = true\" from this [[forward]] block.",
                        "無法用 IPv6 連上伺服器 {}：{}。IPv6 支援暫停 {} 秒。如果伺服器在這個 port 不接受 IPv6 連線，請拿掉這個 [[forward]] 區塊的 \"ipv6_support = true\"。",
                        "IPv6 でサーバー {} に接続できません：{}。IPv6 サポートを {} 秒間停止します。サーバーがこのポートで IPv6 接続を受け付けない場合は、この [[forward]] ブロックから \"ipv6_support = true\" を削除してください。",
                        target,
                        error,
                        IPV6_SUSPENSION.as_secs()
                    );
                    plan = Some(self.fallback(v6));
                }
                _ => {
                    say_limited!(
                        UNREACHABLE,
                        "Cannot reach the server at {}: {}. Is it running and listening on \
                         this address?",
                        "連不上伺服器 {}：{}。它有在執行、而且有監聽這個位址嗎？",
                        "サーバー {} に接続できません：{}。サーバーは起動していて、このアドレスで待ち受けていますか？",
                        target,
                        error
                    );
                    return;
                }
            }
        };

        if self.config.log_connections {
            match client {
                Some(Client {
                    shown,
                    fallback_for: Some(v6),
                }) => say!(
                    "{} connected via {} to port {}, forwarded to port {} as fallback {}",
                    "{} 經由 {} 連到 port {}，轉送到 port {}，fallback 為 {}",
                    "{} が {} 経由でポート {} に接続、ポート {} に転送、fallback は {}",
                    v6,
                    peer_ip,
                    forward.listen,
                    forward.target,
                    shown
                ),
                Some(Client { shown, .. }) => say!(
                    "{} connected via {} to port {}, forwarded to port {}",
                    "{} 經由 {} 連到 port {}，轉送到 port {}",
                    "{} が {} 経由でポート {} に接続、ポート {} に転送",
                    shown,
                    peer_ip,
                    forward.listen,
                    forward.target
                ),
                None => {}
            }
        }

        let _ = inbound.set_nodelay(true);
        let _ = outbound.set_nodelay(true);
        let _ = socket2::SockRef::from(&inbound).set_tcp_keepalive(&KEEPALIVE);
        let mut stopping = self.stopping.subscribe();
        if outbound.write_all(&leftover).await.is_ok() {
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                () = async { let _ = stopping.wait_for(|stopping| *stopping).await; } => {}
            }
        }
        drop(outbound);
        drop(inbound);
        drop(stopping);

        if let Some(registration) = registration {
            tokio::time::sleep(TEARDOWN_GRACE).await;
            self.nat.unregister(&registration);
        }
    }

    /// How the server is to see the client the header names, and the
    /// address of this machine to reach the server on, when one is called for.
    fn present(&self, named: IpAddr, forward: Forward) -> (Client, Option<SocketAddr>) {
        let v6 = match named {
            IpAddr::V4(_) => {
                let client = Client {
                    shown: named,
                    fallback_for: None,
                };
                return (client, reply_source(named));
            }
            IpAddr::V6(v6) => v6,
        };
        let suspended = self
            .ipv6_resumes
            .lock()
            .unwrap()
            .get(&forward.target)
            .is_some_and(|resumes| std::time::Instant::now() < *resumes);
        if forward.ipv6_support && !suspended {
            if let Some(local) = reply_source(named) {
                let client = Client {
                    shown: named,
                    fallback_for: None,
                };
                return (client, Some(local));
            }
            say_limited!(
                NO_IPV6_ROUTE,
                "This machine has no IPv6 route to {}, so the server's answers could not \
                 leave; this connection uses a fallback address instead.",
                "這台主機沒有通往 {} 的 IPv6 路由，伺服器的回覆送不出去；這條連線改用 fallback 位址。",
                "このマシンには {} への IPv6 経路がなく、サーバーの応答を送り出せません。この接続には代わりに fallback アドレスを使います。",
                v6
            );
        }
        self.fallback(v6)
    }

    fn fallback(&self, v6: Ipv6Addr) -> (Client, Option<SocketAddr>) {
        let shown = IpAddr::V4(map_ipv6(v6, self.config.ipv6_fallback));
        let client = Client {
            shown,
            fallback_for: Some(v6),
        };
        (client, reply_source(shown))
    }

    /// Connects to the server at `target`, an address of this machine,
    /// from that same address, presenting `client` as the peer.
    async fn connect(
        &self,
        target: SocketAddr,
        client: Option<IpAddr>,
    ) -> io::Result<(TcpStream, Option<Registration>)> {
        let mut local = target;
        local.set_port(0);
        let mut attempts = 0;
        loop {
            attempts += 1;
            let socket = match local {
                SocketAddr::V4(_) => TcpSocket::new_v4()?,
                SocketAddr::V6(_) => TcpSocket::new_v6()?,
            };
            socket.bind(local)?;
            let proxy_port = socket.local_addr()?.port();
            // Registered before the SYN leaves, so the first packet is already translated.
            let registration = match client {
                Some(client) => {
                    match self
                        .nat
                        .register(local.ip(), proxy_port, target.port(), client)
                    {
                        Ok(registration) => Some(registration),
                        Err(_) if attempts < BIND_ATTEMPTS => continue,
                        Err(_) => return Err(io::ErrorKind::AddrInUse.into()),
                    }
                }
                None => None,
            };
            let connected = match timeout(CONNECT_TIMEOUT, socket.connect(target)).await {
                Ok(result) => result,
                Err(_) => Err(io::ErrorKind::TimedOut.into()),
            };
            return match connected {
                Ok(stream) => Ok((stream, registration)),
                Err(error) => {
                    if let Some(registration) = &registration {
                        self.nat.unregister(registration);
                    }
                    Err(error)
                }
            };
        }
    }
}

/// Spaces out new connections to the server.
///
/// The connection to the server is local, so its handshake takes no time and a
/// few hundred can complete within milliseconds, faster than a server takes
/// them off its accept queue. Once that queue is full Windows drops further
/// SYNs without answering, and the dropped ones wait seconds for a retransmit.
/// Arriving over a real network, the same connections would be spread out;
/// this restores that spacing.
struct Pacer {
    interval: Duration,
    next: std::sync::Mutex<tokio::time::Instant>,
}

impl Pacer {
    /// How many connections may go at once after an idle spell.
    const BURST: u32 = 16;
    /// A connection whose turn is further off than this is refused instead of
    /// queued: by then a client has given up, and a queue without an end
    /// would hold every waiting connection's memory for as long as a flood lasts.
    const MAX_WAIT: Duration = Duration::from_secs(10);

    fn new(per_second: u32) -> Self {
        Self {
            interval: Duration::from_secs(1) / per_second,
            next: std::sync::Mutex::new(tokio::time::Instant::now()),
        }
    }

    /// Waits for this connection's turn. `false` when the turn is too far off
    /// to wait for.
    async fn wait(&self) -> bool {
        match self.reserve() {
            Some(turn) => {
                tokio::time::sleep_until(turn).await;
                true
            }
            None => false,
        }
    }

    /// Takes the next turn, unless it is further off than [`Self::MAX_WAIT`].
    fn reserve(&self) -> Option<tokio::time::Instant> {
        let mut next = self.next.lock().unwrap();
        let now = tokio::time::Instant::now();
        let earliest = now.checked_sub(self.interval * Self::BURST).unwrap_or(now);
        let turn = (*next).max(earliest);
        if turn > now + Self::MAX_WAIT {
            return None;
        }
        *next = turn + self.interval;
        Some(turn)
    }
}

/// Reads until the header is complete. Returns the client it names and any
/// payload bytes that arrived in the same reads.
async fn read_header(stream: &mut TcpStream) -> Result<(Option<SocketAddr>, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 1024];
    loop {
        match proxy_protocol::parse(&buf) {
            Parsed::Header { len, source } => return Ok((source, buf.split_off(len))),
            Parsed::Invalid(reason) => return Err(reason.to_string()),
            Parsed::Incomplete => {}
        }
        if buf.len() > proxy_protocol::MAX_HEADER_LEN {
            return Err(proxy_protocol::Reason::V2TooLarge.to_string());
        }
        match stream.read(&mut chunk).await {
            Ok(0) => {
                return Err(text!(
                    "it was closed before a PROXY protocol header arrived",
                    "對方還沒送出 PROXY protocol 標頭就斷線了",
                    "PROXY protocol ヘッダーが届く前に切断されました"
                ));
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(error) => return Err(error.to_string()),
        }
    }
}

/// The address of this machine the proxy connected to.
fn arrival_address(inbound: &TcpStream) -> Option<SocketAddr> {
    let address = match inbound.local_addr().ok().map(|addr| canonical(addr.ip())) {
        Some(IpAddr::V4(v4)) if !v4.is_loopback() || cfg!(not(windows)) => Some(v4),
        // Windows drops a packet that pairs a loopback address with a public
        // one, so a loopback or IPv6 arrival uses the primary address.
        _ => primary_ipv4(),
    };
    address.map(|v4| SocketAddr::new(v4.into(), 0))
}

/// The address of this machine that packets to `client` leave from, of the
/// same family as `client`.
///
/// The server answers the client from the address it was reached on, and
/// Windows routes by source address: an answer from an interface with no route
/// to the client is discarded before it can be intercepted. Reaching the
/// server on this address is what guarantees its answers get out.
#[cfg(windows)]
fn reply_source(client: IpAddr) -> Option<SocketAddr> {
    let any: IpAddr = match client {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    // Connecting a UDP socket sends nothing; it only makes the system choose a route.
    let socket = UdpSocket::bind((any, 0)).ok()?;
    socket.connect((client, 9)).ok()?;
    let mut local = socket.local_addr().ok()?;
    local.set_port(0);
    // A link-local source means the route leads nowhere beyond the local network.
    let link_local = matches!(local.ip(), IpAddr::V6(v6) if v6.is_unicast_link_local());
    (!local.ip().is_unspecified() && !local.ip().is_loopback() && !link_local).then_some(local)
}

/// Without interception there is no reply path to protect: an IPv4 client is
/// relayed from the address the proxy arrived on, an IPv6 one over loopback.
#[cfg(not(windows))]
fn reply_source(client: IpAddr) -> Option<SocketAddr> {
    client
        .is_ipv6()
        .then_some(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 0))
}

/// The line for a connection closed because nothing can be forwarded over
/// IPv4. `client` is absent when the proxy spoke for itself.
fn closed_without_ipv4_route(client: Option<IpAddr>, proxy: IpAddr, listen: u16) -> String {
    match client {
        Some(client) => text!(
            "Closed {} via {} to port {}: this machine has no IPv4 route to forward it over.",
            "已關閉 {} 經由 {} 連到 port {} 的連線：這台主機沒有 IPv4 路由，無法轉送。",
            "{} が {} 経由でポート {} に接続しましたが、閉じました：このマシンには IPv4 経路がなく、転送できません。",
            client,
            proxy,
            listen
        ),
        None => text!(
            "Closed a connection from {} to port {}: this machine has no IPv4 route to \
             forward it over.",
            "已關閉來自 {} 連到 port {} 的連線：這台主機沒有 IPv4 路由，無法轉送。",
            "{} からポート {} への接続を閉じました：このマシンには IPv4 経路がなく、転送できません。",
            proxy,
            listen
        ),
    }
}

/// What a machine with no IPv4 route can still do, said once at start-up.
pub fn without_ipv4_route_notice(any_ipv6_support: bool) -> String {
    if any_ipv6_support {
        text!(
            "This machine has no IPv4 route: only IPv6 clients can be served, and only on \
             ports with IPv6 support on.",
            "這台主機沒有 IPv4 路由：只有 IPv6 用戶端連得進來，而且只限已啟用 IPv6 支援的 port。",
            "このマシンには IPv4 経路がありません。接続できるのは IPv6 クライアントだけで、IPv6 サポートを有効にしたポートに限られます。"
        )
    } else {
        text!(
            "This machine has no IPv4 route: no client can be served until a [[forward]] \
             block has \"ipv6_support = true\".",
            "這台主機沒有 IPv4 路由：要在 [[forward]] 區塊加上 \"ipv6_support = true\"，IPv6 用戶端才連得進來。",
            "このマシンには IPv4 経路がありません。[[forward]] ブロックに \"ipv6_support = true\" を加えるまで、どのクライアントも接続できません。"
        )
    }
}

/// Whether a host would accept packets claiming to come from `addr`.
fn is_presentable(addr: IpAddr) -> bool {
    let broadcast = matches!(addr, IpAddr::V4(v4) if v4.is_broadcast());
    !(addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() || broadcast)
}

/// The address this machine uses to reach the internet. Connecting a UDP
/// socket sends nothing; it only makes the system choose a route.
pub fn primary_ipv4() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    #[test]
    fn a_connection_closed_for_want_of_an_ipv4_route_names_client_proxy_and_port() {
        let proxy: IpAddr = "2001:db8::10".parse().unwrap();
        assert_eq!(
            closed_without_ipv4_route(Some("198.51.100.24".parse().unwrap()), proxy, 12000),
            "Closed 198.51.100.24 via 2001:db8::10 to port 12000: this machine has no IPv4 \
             route to forward it over."
        );
        assert_eq!(
            closed_without_ipv4_route(None, proxy, 12000),
            "Closed a connection from 2001:db8::10 to port 12000: this machine has no IPv4 \
             route to forward it over."
        );
    }

    #[test]
    fn the_notice_without_an_ipv4_route_says_what_still_works() {
        assert!(without_ipv4_route_notice(true).ends_with("on ports with IPv6 support on."));
        assert!(without_ipv4_route_notice(false).ends_with("\"ipv6_support = true\"."));
    }

    /// A server that reports each connection's first bytes, echoing them back.
    async fn echo_server() -> (u16, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let _ = tx.send(buf[..n].to_vec());
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (port, rx)
    }

    async fn start(trusted: &str, target_port: u16) -> (SocketAddr, Arc<NatTable>) {
        start_with(trusted, target_port, "").await
    }

    async fn start_with(
        trusted: &str,
        target_port: u16,
        forward_extra: &str,
    ) -> (SocketAddr, Arc<NatTable>) {
        start_on("127.0.0.1:0", trusted, target_port, forward_extra).await
    }

    async fn start_on(
        bind: &str,
        trusted: &str,
        target_port: u16,
        forward_extra: &str,
    ) -> (SocketAddr, Arc<NatTable>) {
        let (addr, nat, _proxy) = start_proxy(bind, trusted, target_port, forward_extra).await;
        (addr, nat)
    }

    async fn start_proxy(
        bind: &str,
        trusted: &str,
        target_port: u16,
        forward_extra: &str,
    ) -> (SocketAddr, Arc<NatTable>, Arc<Proxy>) {
        let listener = TcpListener::bind(bind).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let source = format!(
            "trusted_proxies = [\"{trusted}\"]\nheader_timeout_seconds = 1\n[[forward]]\nlisten = {}\ntarget = {target_port}\n{forward_extra}\n",
            addr.port()
        );
        let nat = Arc::new(NatTable::new());
        let config = config::parse(&source).unwrap();
        let forward = config.forwards[0];
        let proxy = Proxy::new(config, Arc::clone(&nat));
        tokio::spawn(Arc::clone(&proxy).serve(vec![listener], forward));
        (addr, nat, proxy)
    }

    /// Returns what arrives next; empty once the other side has closed or reset.
    async fn read_some(stream: &mut TcpStream) -> Vec<u8> {
        let mut buf = [0u8; 1024];
        let n = timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .expect("timed out")
            .unwrap_or(0);
        buf[..n].to_vec()
    }

    #[tokio::test]
    async fn relays_the_payload_without_the_header_and_registers_the_client() {
        let (target_port, mut seen) = echo_server().await;
        let (addr, nat) = start("127.0.0.1", target_port).await;

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"PROXY TCP4 198.51.100.24 10.0.0.5 51234 443\r\nhello")
            .await
            .unwrap();
        assert_eq!(seen.recv().await.unwrap(), b"hello");
        assert_eq!(read_some(&mut client).await, b"hello");
        assert_eq!(nat.len(), 1);

        client.write_all(b"again").await.unwrap();
        assert_eq!(read_some(&mut client).await, b"again");
    }

    #[tokio::test]
    async fn a_proxy_connecting_over_ipv6_is_served_like_one_over_ipv4() {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let target_port = listener.local_addr().unwrap().port();
        let (addr, nat) = start_on("[::1]:0", "::1", target_port, "ipv6_support = true").await;

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"PROXY TCP6 2001:db8::1 2001:db8::2 4000 443\r\nhello")
            .await
            .unwrap();
        let (mut server_side, _) = listener.accept().await.unwrap();
        assert_eq!(read_some(&mut server_side).await, b"hello");
        assert_eq!(nat.len(), 1);
    }

    #[tokio::test]
    async fn a_proxy_over_ipv6_outside_trusted_proxies_is_refused() {
        let (target_port, _seen) = echo_server().await;
        let (addr, nat) = start_on("[::1]:0", "2001:db8::/32", target_port, "").await;

        let mut client = TcpStream::connect(addr).await.unwrap();
        let _ = client
            .write_all(b"PROXY TCP4 198.51.100.24 10.0.0.5 51234 443\r\nhello")
            .await;
        assert!(read_some(&mut client).await.is_empty());
        assert_eq!(nat.len(), 0);
    }

    #[tokio::test]
    async fn header_split_across_packets_is_reassembled() {
        let (target_port, mut seen) = echo_server().await;
        let (addr, _nat) = start("127.0.0.1", target_port).await;

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.set_nodelay(true).unwrap();
        for part in [
            &b"PROXY TCP4 198.51."[..],
            b"100.24 10.0.0.5 51234 443\r",
            b"\nhi",
        ] {
            client.write_all(part).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(seen.recv().await.unwrap(), b"hi");
    }

    #[tokio::test]
    async fn local_command_is_relayed_without_translation() {
        let (target_port, mut seen) = echo_server().await;
        let (addr, nat) = start("127.0.0.1", target_port).await;

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(b"PROXY UNKNOWN\r\nping").await.unwrap();
        assert_eq!(seen.recv().await.unwrap(), b"ping");
        assert_eq!(nat.len(), 0);
    }

    #[tokio::test]
    async fn ipv6_client_is_registered_under_its_fallback() {
        let (target_port, mut seen) = echo_server().await;
        let (addr, nat) = start("127.0.0.1", target_port).await;

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"PROXY TCP6 2001:db8::1 2001:db8::2 4000 443\r\nv6")
            .await
            .unwrap();
        assert_eq!(seen.recv().await.unwrap(), b"v6");
        assert_eq!(nat.len(), 1);
    }

    #[tokio::test]
    async fn untrusted_peer_is_dropped_before_reaching_the_server() {
        let (target_port, mut seen) = echo_server().await;
        let (addr, nat) = start("203.0.113.1", target_port).await;

        let mut client = TcpStream::connect(addr).await.unwrap();
        let _ = client
            .write_all(b"PROXY TCP4 198.51.100.24 10.0.0.5 51234 443\r\nhello")
            .await;
        assert_eq!(read_some(&mut client).await, b"");
        assert!(seen.try_recv().is_err());
        assert_eq!(nat.len(), 0);
    }

    #[tokio::test]
    async fn connection_without_a_header_is_closed() {
        let (target_port, mut seen) = echo_server().await;
        let (addr, _nat) = start("127.0.0.1", target_port).await;

        let mut plain = TcpStream::connect(addr).await.unwrap();
        plain.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        assert_eq!(read_some(&mut plain).await, b"");

        let mut silent = TcpStream::connect(addr).await.unwrap();
        assert_eq!(read_some(&mut silent).await, b"");
        assert!(seen.try_recv().is_err());
    }

    #[tokio::test]
    async fn header_naming_an_impossible_client_is_refused() {
        let (target_port, mut seen) = echo_server().await;
        let (addr, nat) = start("127.0.0.1", target_port).await;

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"PROXY TCP4 224.0.0.1 10.0.0.5 51234 443\r\nhello")
            .await
            .unwrap();
        assert_eq!(read_some(&mut client).await, b"");
        assert!(seen.try_recv().is_err());
        assert_eq!(nat.len(), 0);
    }

    #[tokio::test]
    async fn registration_is_removed_after_the_connection_ends() {
        let (target_port, mut seen) = echo_server().await;
        let (addr, nat) = start("127.0.0.1", target_port).await;

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"PROXY TCP4 198.51.100.24 10.0.0.5 51234 443\r\nbye")
            .await
            .unwrap();
        assert_eq!(seen.recv().await.unwrap(), b"bye");
        drop(client);
        tokio::time::sleep(TEARDOWN_GRACE + Duration::from_secs(1)).await;
        assert_eq!(nat.len(), 0);
    }

    #[tokio::test]
    async fn stopping_closes_the_connections_and_waits_for_them() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = listener.local_addr().unwrap().port();
        let (addr, _nat, proxy) = start_proxy("127.0.0.1:0", "127.0.0.1", target_port, "").await;

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"PROXY TCP4 198.51.100.24 10.0.0.5 51234 443\r\nhello")
            .await
            .unwrap();
        let (mut server_side, _) = listener.accept().await.unwrap();
        assert_eq!(read_some(&mut server_side).await, b"hello");

        let start = std::time::Instant::now();
        proxy.stop().await;
        assert!(start.elapsed() < STOP_WAIT);
        assert_eq!(proxy.stopping.receiver_count(), 0);
        assert!(read_some(&mut server_side).await.is_empty());
        assert!(read_some(&mut client).await.is_empty());
    }

    #[tokio::test]
    async fn stopping_with_no_connection_open_takes_no_time() {
        let (_addr, _nat, proxy) = start_proxy("127.0.0.1:0", "127.0.0.1", 9, "").await;
        let start = std::time::Instant::now();
        proxy.stop().await;
        assert!(start.elapsed() < LAST_PACKETS);
    }

    #[test]
    fn stop_wait_covers_both_steps_of_stopping() {
        assert!(STOP_WAIT > CLOSE_WAIT + LAST_PACKETS);
    }

    #[tokio::test]
    async fn one_server_without_ipv6_does_not_suspend_it_for_another() {
        let source = "trusted_proxies = [\"127.0.0.1\"]\n\
                      [[forward]]\nlisten = 8443\ntarget = 443\nipv6_support = true\n\
                      [[forward]]\nlisten = 8444\ntarget = 444\nipv6_support = true\n";
        let config = config::parse(source).unwrap();
        let (first, second) = (config.forwards[0], config.forwards[1]);
        let proxy = Proxy::new(config, Arc::new(NatTable::new()));
        proxy
            .ipv6_resumes
            .lock()
            .unwrap()
            .insert(first.target, std::time::Instant::now() + IPV6_SUSPENSION);
        let named: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(proxy.present(named, first).0.fallback_for.is_some());
        assert!(proxy.present(named, second).0.fallback_for.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn pacer_lets_a_burst_through_then_spaces_the_rest() {
        let pacer = Pacer::new(100);
        tokio::time::advance(Duration::from_secs(1)).await;
        let start = tokio::time::Instant::now();
        // The banked burst, plus the slot that is due right now.
        for _ in 0..=Pacer::BURST {
            assert!(pacer.wait().await);
        }
        assert_eq!(start.elapsed(), Duration::ZERO);
        for _ in 0..10 {
            assert!(pacer.wait().await);
        }
        assert_eq!(start.elapsed(), Duration::from_millis(100));
    }

    #[tokio::test(start_paused = true)]
    async fn pacer_does_not_bank_more_than_one_burst_while_idle() {
        let pacer = Pacer::new(100);
        tokio::time::advance(Duration::from_secs(60)).await;
        let start = tokio::time::Instant::now();
        for _ in 0..=Pacer::BURST + 5 {
            assert!(pacer.wait().await);
        }
        assert_eq!(start.elapsed(), Duration::from_millis(50));
    }

    #[tokio::test(start_paused = true)]
    async fn pacer_refuses_a_turn_that_is_too_far_off() {
        let pacer = Pacer::new(1);
        tokio::time::advance(Duration::from_secs(60)).await;
        // The banked burst, the turn due now, and one turn for each second of the wait.
        let queued = u64::from(Pacer::BURST) + 1 + Pacer::MAX_WAIT.as_secs();
        for _ in 0..queued {
            assert!(pacer.reserve().is_some());
        }
        assert!(pacer.reserve().is_none());
        assert!(!pacer.wait().await);
    }

    #[tokio::test]
    async fn ipv6_client_gets_a_fallback_when_the_server_refuses_ipv6() {
        // An IPv4-only server: nothing listens on [::1] at its port.
        let (target_port, mut seen) = echo_server().await;
        let (addr, nat) = start_with("127.0.0.1", target_port, "ipv6_support = true").await;

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"PROXY TCP6 2001:db8::1 2001:db8::2 4000 443\r\nv6")
            .await
            .unwrap();
        assert_eq!(seen.recv().await.unwrap(), b"v6");
        assert_eq!(nat.len(), 1);
    }

    #[tokio::test]
    async fn ipv6_client_keeps_its_own_address_where_the_forward_allows_it() {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let target_port = listener.local_addr().unwrap().port();
        let (addr, nat) = start_with("127.0.0.1", target_port, "ipv6_support = true").await;

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"PROXY TCP6 2001:db8::1 2001:db8::2 4000 443\r\nv6")
            .await
            .unwrap();
        let (mut server_side, _) = listener.accept().await.unwrap();
        assert_eq!(read_some(&mut server_side).await, b"v6");
        assert_eq!(nat.len(), 1);
    }
}
