//! Throws generated input at the code that reads what a stranger or a user's
//! editor wrote: the header parser, the packet rewriter and the settings file.
//!
//! The input is pseudo-random but the same on every run. `FUZZ_ROUNDS` sets how
//! many rounds each test takes, and `FUZZ_SEED` where the sequence starts.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::cidr::{Cidr4, map_ipv6};
use crate::config;
use crate::nat::{NatTable, Rewrite};
use crate::proxy_protocol::{MAX_HEADER_LEN, Parsed, parse};

/// SplitMix64.
struct Random(u64);

impl Random {
    fn new() -> Self {
        Self(setting("FUZZ_SEED", 1))
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut x = self.0;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    fn byte(&mut self) -> u8 {
        self.next() as u8
    }

    fn port(&mut self) -> u16 {
        self.next() as u16
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }

    fn v4(&mut self) -> Ipv4Addr {
        Ipv4Addr::from(self.next() as u32)
    }

    fn v6(&mut self) -> Ipv6Addr {
        Ipv6Addr::from((u128::from(self.next()) << 64) | u128::from(self.next()))
    }

    /// Changes, drops, repeats or inserts a few bytes.
    fn damage(&mut self, bytes: &mut Vec<u8>) {
        for _ in 0..=self.below(4) {
            if bytes.is_empty() {
                return;
            }
            let at = self.below(bytes.len());
            match self.below(4) {
                0 => bytes[at] = self.byte(),
                1 => {
                    bytes.remove(at);
                }
                2 => bytes.insert(at, bytes[at]),
                _ => bytes.truncate(at),
            }
        }
    }
}

fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn rounds() -> u64 {
    setting("FUZZ_ROUNDS", 20_000)
}

const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

/// A well-formed header and the client it names.
fn header(random: &mut Random) -> (Vec<u8>, SocketAddr) {
    let (source, destination): (IpAddr, IpAddr) = if random.chance(2) {
        (random.v4().into(), random.v4().into())
    } else {
        (random.v6().into(), random.v6().into())
    };
    let client = SocketAddr::new(source, random.port());
    let to = random.port();
    if random.chance(2) {
        let family = if source.is_ipv4() { "TCP4" } else { "TCP6" };
        let line = format!(
            "PROXY {family} {source} {destination} {} {to}\r\n",
            client.port()
        );
        return (line.into_bytes(), client);
    }
    let mut body = Vec::new();
    for address in [source, destination] {
        match address {
            IpAddr::V4(v4) => body.extend(v4.octets()),
            IpAddr::V6(v6) => body.extend(v6.octets()),
        }
    }
    body.extend(client.port().to_be_bytes());
    body.extend(to.to_be_bytes());
    if random.chance(2) {
        // Extensions after the addresses are skipped.
        let len = random.below(300);
        body.extend(random.bytes(len));
    }
    let mut header = V2_SIGNATURE.to_vec();
    header.extend([0x21, if source.is_ipv4() { 0x11 } else { 0x21 }]);
    header.extend((body.len() as u16).to_be_bytes());
    header.extend(body);
    (header, client)
}

#[test]
fn a_header_is_read_the_same_however_it_is_cut_up() {
    let mut random = Random::new();
    for round in 0..rounds() {
        let (header, client) = header(&mut random);
        for _ in 0..4 {
            let cut = random.below(header.len());
            assert_eq!(
                parse(&header[..cut]),
                Parsed::Incomplete,
                "round {round}, cut {cut}"
            );
        }
        let expected = Parsed::Header {
            len: header.len(),
            source: Some(client),
        };
        assert_eq!(parse(&header), expected, "round {round}");
        let payload = random.below(50);
        let with_payload = [header, random.bytes(payload)].concat();
        assert_eq!(parse(&with_payload), expected, "round {round}");
    }
}

#[test]
fn damaged_headers_never_panic_and_never_wait_for_ever() {
    let mut random = Random::new();
    for round in 0..rounds() {
        let mut bytes = if random.chance(8) {
            let len = random.below(200);
            random.bytes(len)
        } else {
            header(&mut random).0
        };
        random.damage(&mut bytes);
        // A verdict once reached stands, whatever bytes follow.
        let mut verdict = None;
        for end in 0..=bytes.len() {
            let parsed = parse(&bytes[..end]);
            if let Parsed::Header { len, .. } = parsed {
                assert!(len <= end && len <= MAX_HEADER_LEN, "round {round}");
            }
            match &verdict {
                None if parsed != Parsed::Incomplete => verdict = Some(parsed),
                Some(verdict) => assert_eq!(&parsed, verdict, "round {round}, {end} bytes"),
                None => {}
            }
        }
        // The caller stops reading past the longest header there may be.
        bytes.resize(MAX_HEADER_LEN + 1, b'x');
        assert_ne!(parse(&bytes), Parsed::Incomplete, "round {round}");
    }
}

/// A TCP packet with valid checksums, IPv4 options and a payload of any length.
fn packet(random: &mut Random, from: SocketAddr, to: SocketAddr) -> Vec<u8> {
    let payload = random.below(80);
    let mut tcp = random.bytes(20 + payload);
    tcp[0..2].copy_from_slice(&from.port().to_be_bytes());
    tcp[2..4].copy_from_slice(&to.port().to_be_bytes());
    match (from.ip(), to.ip()) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let words = 5 + random.below(11);
            let mut packet = random.bytes(words * 4);
            packet[0] = 0x40 | words as u8;
            packet[6] = 0x40; // do not fragment
            packet[7] = 0;
            packet[9] = 6;
            packet[12..16].copy_from_slice(&from.octets());
            packet[16..20].copy_from_slice(&to.octets());
            packet.extend(tcp);
            packet
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            let mut packet = random.bytes(40);
            packet[0] = 0x60;
            packet[6] = 6;
            packet[8..24].copy_from_slice(&from.octets());
            packet[24..40].copy_from_slice(&to.octets());
            packet.extend(tcp);
            packet
        }
        _ => unreachable!("both ends are of one family"),
    }
}

/// The one's-complement sum of the bytes a checksum covers, itself included:
/// all ones when it is right.
fn checksum_is_right(parts: &[&[u8]]) -> bool {
    let mut sum = 0u64;
    for part in parts {
        for pair in part.chunks(2) {
            sum += u64::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
        }
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

fn checksums_are_right(packet: &[u8]) -> bool {
    let (tcp_at, addresses) = if packet[0] >> 4 == 4 {
        let header = usize::from(packet[0] & 0x0f) * 4;
        if !checksum_is_right(&[&packet[..header]]) {
            return false;
        }
        (header, 12..20)
    } else {
        (40, 8..40)
    };
    let tcp = &packet[tcp_at..];
    let length = (tcp.len() as u32).to_be_bytes();
    checksum_is_right(&[&packet[addresses], &length, &[0, 6], tcp])
}

#[test]
fn a_packet_goes_to_the_server_and_its_answer_comes_back() {
    let mut random = Random::new();
    for round in 0..rounds() {
        let (local, client): (IpAddr, IpAddr) = if random.chance(2) {
            (random.v4().into(), random.v4().into())
        } else {
            (random.v6().into(), random.v6().into())
        };
        if local == client {
            continue;
        }
        let (proxy_port, target_port) = (random.port(), random.port());
        if proxy_port == target_port {
            continue;
        }
        let nat = NatTable::new();
        nat.register(local, proxy_port, target_port, client)
            .unwrap();
        let at = |ip, port| SocketAddr::new(ip, port);

        let there = packet(&mut random, at(local, proxy_port), at(local, target_port));
        let mut rewritten = there.clone();
        assert_eq!(
            nat.rewrite(&mut rewritten),
            Rewrite::ToServer { local, client }
        );
        assert!(checksums_are_right(&rewritten), "round {round}");
        let as_client = packet(&mut random, at(client, proxy_port), at(local, target_port));
        assert_eq!(
            addresses(&rewritten),
            addresses(&as_client),
            "round {round}"
        );
        assert_eq!(payload(&rewritten), payload(&there), "round {round}");

        let back = packet(&mut random, at(local, target_port), at(client, proxy_port));
        let mut rewritten = back.clone();
        assert_eq!(nat.rewrite(&mut rewritten), Rewrite::ToProxy { local });
        assert!(checksums_are_right(&rewritten), "round {round}");
        assert_eq!(payload(&rewritten), payload(&back), "round {round}");

        // Someone else on the same port is none of this program's business.
        let stranger = if local.is_ipv4() {
            IpAddr::from(random.v4())
        } else {
            random.v6().into()
        };
        if stranger != client && stranger != local {
            let (server, elsewhere) = (at(local, target_port), at(stranger, proxy_port));
            let to_a_stranger = packet(&mut random, server, elsewhere);
            // From the same local port to another machine's port of that number.
            let (relay, elsewhere) = (at(local, proxy_port), at(stranger, target_port));
            let to_another_server = packet(&mut random, relay, elsewhere);
            for direct in [to_a_stranger, to_another_server] {
                let mut untouched = direct.clone();
                assert_eq!(nat.rewrite(&mut untouched), Rewrite::Untouched);
                assert_eq!(untouched, direct);
            }
        }
    }
}

fn addresses(packet: &[u8]) -> &[u8] {
    if packet[0] >> 4 == 4 {
        &packet[12..20]
    } else {
        &packet[8..40]
    }
}

fn payload(packet: &[u8]) -> &[u8] {
    let tcp_at = if packet[0] >> 4 == 4 {
        usize::from(packet[0] & 0x0f) * 4
    } else {
        40
    };
    &packet[tcp_at + 20..]
}

#[test]
fn damaged_packets_never_panic_and_are_changed_only_when_said_so() {
    let mut random = Random::new();
    let nat = NatTable::new();
    let (local, client) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(198, 51, 100, 7));
    let local6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let client6 = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 7);
    nat.register(local.into(), 50000, 443, client.into())
        .unwrap();
    nat.register(local6.into(), 50000, 443, client6.into())
        .unwrap();
    for round in 0..rounds() {
        let ends: [IpAddr; 2] = if random.chance(2) {
            [local.into(), client.into()]
        } else {
            [local6.into(), client6.into()]
        };
        let from = SocketAddr::new(random.pick(&ends), random.pick(&[50000, 443]));
        let to = SocketAddr::new(random.pick(&ends), random.pick(&[50000, 443]));
        let mut damaged = packet(&mut random, from, to);
        random.damage(&mut damaged);
        let before = damaged.clone();
        if nat.rewrite(&mut damaged) == Rewrite::Untouched {
            assert_eq!(damaged, before, "round {round}");
        } else {
            assert!(checksums_are_right(&damaged), "round {round}");
            assert_eq!(damaged.len(), before.len(), "round {round}");
        }
    }
}

#[test]
fn damaged_settings_never_panic() {
    let mut random = Random::new();
    let words = [
        "listen",
        "target",
        "forward",
        "=",
        "[[",
        "]]",
        "[",
        "]",
        "\"",
        "\n",
        "true",
        "-1",
        "0",
        "99999999999999999999",
        "0x10",
        "1.5",
        "2026-01-01",
        "trusted_proxies",
        "language",
        ",",
        "/33",
        "::",
        "ipv6_support",
        "#",
        "\u{3000}",
        "\u{feff}",
        "\0",
    ];
    // The parser is slower than the others.
    for _ in 0..rounds() / 10 {
        let template = random.pick(&[
            config::TEMPLATE_EN,
            config::TEMPLATE_ZH,
            config::TEMPLATE_JA,
        ]);
        let mut text: Vec<char> = template.chars().collect();
        for _ in 0..random.below(12) {
            let at = random.below(text.len());
            if random.chance(2) {
                text.splice(at..at, random.pick(&words).chars());
            } else {
                let end = (at + random.below(20)).min(text.len());
                text.drain(at..end);
            }
            if text.is_empty() {
                break;
            }
        }
        let source: String = text.into_iter().collect();
        match config::parse(&source) {
            Ok(config) => assert!(!config.trusted_proxies.is_empty()),
            Err(error) => assert!(!error.to_string().is_empty()),
        }
    }
}

#[test]
fn fallback_addresses_stay_inside_their_network() {
    let mut random = Random::new();
    for round in 0..rounds() {
        let prefix = random.below(31);
        let pool: Cidr4 = format!("{}/{prefix}", random.v4()).parse().unwrap();
        let client = random.v6();
        let shown = map_ipv6(client, pool);
        assert!(pool.contains(shown), "round {round}");
        assert_ne!(shown, pool.network, "round {round}");
        assert_eq!(shown, map_ipv6(client, pool), "round {round}");
    }
}
