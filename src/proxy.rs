//! Accepts connections from the proxies, reads the PROXY protocol header and
//! relays the rest to the game server over a connection the NAT table rewrites.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::timeout;

use crate::cidr::{canonical, map_ipv6};
use crate::config::Config;
use crate::nat::{NatTable, Registration};
use crate::proxy_protocol::{self, Parsed};
use crate::{say, text};

/// Long enough for the system to retransmit a lost SYN twice: Windows Server
/// 2019 waits 3 seconds before the first retry and 6 before the second.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a finished connection stays in the NAT table, so the last packets
/// of its teardown are still translated.
const TEARDOWN_GRACE: Duration = Duration::from_secs(5);
const BIND_ATTEMPTS: usize = 8;
/// Log one rejected untrusted peer out of this many, so a flood cannot fill the disk.
const REJECT_LOG_INTERVAL: u64 = 100;

pub struct Proxy {
    config: Config,
    nat: Arc<NatTable>,
    rejected: AtomicU64,
    pacer: Pacer,
}

impl Proxy {
    pub fn new(config: Config, nat: Arc<NatTable>) -> Arc<Self> {
        let config_rate = config.connections_per_second;
        Arc::new(Self {
            config,
            nat,
            rejected: AtomicU64::new(0),
            pacer: Pacer::new(config_rate),
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener, target_port: u16) {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let proxy = Arc::clone(&self);
                    tokio::spawn(async move { proxy.handle(stream, peer, target_port).await });
                }
                // Out of handles or memory: back off instead of spinning.
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }

    async fn handle(&self, mut inbound: TcpStream, peer: SocketAddr, target_port: u16) {
        let peer_ip = canonical(peer.ip());
        if !self.config.is_trusted(peer_ip) {
            let count = self.rejected.fetch_add(1, Ordering::Relaxed);
            if count.is_multiple_of(REJECT_LOG_INTERVAL) {
                say!(
                    "Refused {} (not in trusted_proxies); {} refused so far.",
                    "已拒絕 {}（不在 trusted_proxies 內）；累計拒絕 {} 次。",
                    peer_ip,
                    count + 1
                );
            }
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
                say!(
                    "Closed a connection from {}: {}.",
                    "已關閉來自 {} 的連線：{}。",
                    peer_ip,
                    reason
                );
                return;
            }
            Err(_) => {
                say!(
                    "Closed a connection from {}: no PROXY protocol header arrived in time. Is \
                     PROXY protocol switched on at the proxy?",
                    "已關閉來自 {} 的連線：等不到 PROXY protocol 標頭。代理伺服器有開啟 PROXY protocol 嗎？",
                    peer_ip
                );
                return;
            }
        };

        let client = match source.map(|addr| canonical(addr.ip())) {
            None => None,
            Some(IpAddr::V4(v4)) => Some((v4, None)),
            Some(IpAddr::V6(v6)) => Some((map_ipv6(v6, self.config.ipv6_pool), Some(v6))),
        };
        if let Some((shown, _)) = client
            && !is_presentable(shown)
        {
            say!(
                "Closed a connection from {}: the header names {} as the player, which no game \
                 server could receive packets from.",
                "已關閉來自 {} 的連線：標頭把 {} 當成玩家位址，遊戲伺服器不可能收到這種來源的封包。",
                peer_ip,
                shown
            );
            return;
        }

        let local = match client {
            Some((shown, _)) => reply_source(shown).or_else(|| arrival_address(&inbound)),
            None => arrival_address(&inbound),
        };
        let Some(local) = local else {
            say!(
                "Cannot relay: this machine has no IPv4 address to reach the game server from.",
                "無法轉送：這台主機沒有可用來連遊戲伺服器的 IPv4 位址。"
            );
            return;
        };

        // A client that is this machine itself needs no translation.
        let shown = client
            .map(|(shown, _)| shown)
            .filter(|shown| *shown != local);
        let (mut outbound, registration) = match self.connect(local, target_port, shown).await {
            Ok(pair) => pair,
            Err(error) => {
                say!(
                    "Cannot reach the game server at {}:{}: {}. Is it running and listening on \
                     this address?",
                    "連不上遊戲伺服器 {}:{}：{}。它有在執行、而且有監聽這個位址嗎？",
                    local,
                    target_port,
                    error
                );
                return;
            }
        };

        if self.config.log_connections {
            match client {
                Some((shown, Some(v6))) => say!(
                    "Player {} (shown to the game server as {}) -> port {}, via {}",
                    "玩家 {}（對遊戲伺服器顯示為 {}）-> port {}，經由 {}",
                    v6,
                    shown,
                    target_port,
                    peer_ip
                ),
                Some((shown, None)) => say!(
                    "Player {} -> port {}, via {}",
                    "玩家 {} -> port {}，經由 {}",
                    shown,
                    target_port,
                    peer_ip
                ),
                None => {}
            }
        }

        let _ = inbound.set_nodelay(true);
        let _ = outbound.set_nodelay(true);
        if outbound.write_all(&leftover).await.is_ok() {
            let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
        }
        drop(outbound);
        drop(inbound);

        if let Some(registration) = registration {
            tokio::time::sleep(TEARDOWN_GRACE).await;
            self.nat.unregister(&registration);
        }
    }

    async fn connect(
        &self,
        local: Ipv4Addr,
        target_port: u16,
        client: Option<Ipv4Addr>,
    ) -> io::Result<(TcpStream, Option<Registration>)> {
        let target = SocketAddr::new(IpAddr::V4(local), target_port);
        self.pacer.wait().await;
        let mut attempts = 0;
        loop {
            attempts += 1;
            let socket = TcpSocket::new_v4()?;
            socket.bind(SocketAddr::new(IpAddr::V4(local), 0))?;
            let proxy_port = socket.local_addr()?.port();
            // Registered before the SYN leaves, so the first packet is already translated.
            let registration = match client {
                Some(client) => match self.nat.register(local, proxy_port, target_port, client) {
                    Ok(registration) => Some(registration),
                    Err(_) if attempts < BIND_ATTEMPTS => continue,
                    Err(_) => {
                        return Err(io::Error::other(text!(
                            "no free local port",
                            "沒有可用的本機 port"
                        )));
                    }
                },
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

/// Spaces out new connections to the game server.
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

    fn new(per_second: u32) -> Self {
        Self {
            interval: Duration::from_secs(1) / per_second,
            next: std::sync::Mutex::new(tokio::time::Instant::now()),
        }
    }

    async fn wait(&self) {
        let slot = {
            let mut next = self.next.lock().unwrap();
            let now = tokio::time::Instant::now();
            let earliest = now.checked_sub(self.interval * Self::BURST).unwrap_or(now);
            let slot = (*next).max(earliest);
            *next = slot + self.interval;
            slot
        };
        tokio::time::sleep_until(slot).await;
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
                    "對方還沒送出 PROXY protocol 標頭就斷線了"
                ));
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(error) => return Err(error.to_string()),
        }
    }
}

/// The address of this machine the proxy connected to.
fn arrival_address(inbound: &TcpStream) -> Option<Ipv4Addr> {
    match inbound.local_addr().ok().map(|addr| canonical(addr.ip())) {
        Some(IpAddr::V4(v4)) if !v4.is_loopback() || cfg!(not(windows)) => Some(v4),
        // Windows drops a packet that pairs a loopback address with a public
        // one, so a loopback or IPv6 arrival uses the primary address.
        _ => primary_ipv4(),
    }
}

/// The address of this machine that packets to `client` leave from.
///
/// The game server answers the client from the address it was reached on, and
/// Windows routes by source address: an answer from an interface with no route
/// to the client is discarded before it can be intercepted. Reaching the
/// server on this address is what guarantees its answers get out.
#[cfg(windows)]
fn reply_source(client: Ipv4Addr) -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect((client, 9)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_unspecified() && !v4.is_loopback() => Some(v4),
        _ => None,
    }
}

/// Without interception there is no reply path to protect.
#[cfg(not(windows))]
fn reply_source(_client: Ipv4Addr) -> Option<Ipv4Addr> {
    None
}

/// Whether a host would accept packets claiming to come from `addr`.
fn is_presentable(addr: Ipv4Addr) -> bool {
    !(addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() || addr.is_broadcast())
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

    /// A game server that reports each connection's first bytes, echoing them back.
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
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let source = format!(
            "trusted_proxies = [\"{trusted}\"]\nheader_timeout_seconds = 1\n[[forward]]\nlisten = {}\ntarget = {target_port}\n",
            addr.port()
        );
        let nat = Arc::new(NatTable::new());
        let proxy = Proxy::new(config::parse(&source).unwrap(), Arc::clone(&nat));
        tokio::spawn(proxy.serve(listener, target_port));
        (addr, nat)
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
    async fn ipv6_client_is_registered_under_its_stand_in() {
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
    async fn untrusted_peer_is_dropped_before_reaching_the_game_server() {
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

    #[tokio::test(start_paused = true)]
    async fn pacer_lets_a_burst_through_then_spaces_the_rest() {
        let pacer = Pacer::new(100);
        tokio::time::advance(Duration::from_secs(1)).await;
        let start = tokio::time::Instant::now();
        // The banked burst, plus the slot that is due right now.
        for _ in 0..=Pacer::BURST {
            pacer.wait().await;
        }
        assert_eq!(start.elapsed(), Duration::ZERO);
        for _ in 0..10 {
            pacer.wait().await;
        }
        assert_eq!(start.elapsed(), Duration::from_millis(100));
    }

    #[tokio::test(start_paused = true)]
    async fn pacer_does_not_bank_more_than_one_burst_while_idle() {
        let pacer = Pacer::new(100);
        tokio::time::advance(Duration::from_secs(60)).await;
        let start = tokio::time::Instant::now();
        for _ in 0..=Pacer::BURST + 5 {
            pacer.wait().await;
        }
        assert_eq!(start.elapsed(), Duration::from_millis(50));
    }
}
