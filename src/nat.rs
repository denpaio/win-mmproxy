//! The address translation that makes the server see the client.
//!
//! The proxy reaches the server over a local connection, `local:port ->
//! local:target_port`. Each packet of that connection has its source rewritten to
//! the client's address, and each reply the server sends towards the client has
//! its destination rewritten back, so the server's socket reports the client as
//! its peer while the bytes still flow through the proxy.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Flow {
    addr: IpAddr,
    proxy_port: u16,
    target_port: u16,
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    peer: IpAddr,
    generation: u64,
}

#[derive(Default)]
struct Maps {
    /// Keyed by the proxy's local address: yields the client to show the server.
    by_local: HashMap<Flow, Entry>,
    /// Keyed by the client's address: yields the proxy's local address.
    by_client: HashMap<Flow, Entry>,
}

#[derive(Default)]
pub struct NatTable {
    maps: RwLock<Maps>,
    next_generation: AtomicU64,
}

/// Identifies one registration, so that removing it cannot remove a newer
/// connection that has since reused the same local port.
#[derive(Debug)]
pub struct Registration {
    local: Flow,
    client: Flow,
    generation: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PortInUse;

impl NatTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fails when another live connection already presents the same client
    /// address and port to the same target port; the caller retries from another
    /// local port. `local` and `client` are of the same family: a packet's two
    /// addresses always are.
    pub fn register(
        &self,
        local: IpAddr,
        proxy_port: u16,
        target_port: u16,
        client: IpAddr,
    ) -> Result<Registration, PortInUse> {
        debug_assert_eq!(local.is_ipv4(), client.is_ipv4());
        let local_flow = Flow {
            addr: local,
            proxy_port,
            target_port,
        };
        let client_flow = Flow {
            addr: client,
            proxy_port,
            target_port,
        };
        let mut maps = self.maps.write().unwrap();
        if maps.by_local.contains_key(&local_flow) || maps.by_client.contains_key(&client_flow) {
            return Err(PortInUse);
        }
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        maps.by_local.insert(
            local_flow,
            Entry {
                peer: client,
                generation,
            },
        );
        maps.by_client.insert(
            client_flow,
            Entry {
                peer: local,
                generation,
            },
        );
        Ok(Registration {
            local: local_flow,
            client: client_flow,
            generation,
        })
    }

    pub fn unregister(&self, registration: &Registration) {
        let mut maps = self.maps.write().unwrap();
        if maps
            .by_local
            .get(&registration.local)
            .is_some_and(|e| e.generation == registration.generation)
        {
            maps.by_local.remove(&registration.local);
        }
        if maps
            .by_client
            .get(&registration.client)
            .is_some_and(|e| e.generation == registration.generation)
        {
            maps.by_client.remove(&registration.client);
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.maps.read().unwrap().by_local.len()
    }

    /// Rewrites `packet` in place if it belongs to a registered connection.
    ///
    /// A rewritten packet has valid checksums and must be delivered to the local
    /// stack as an inbound packet.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn rewrite(&self, packet: &mut [u8]) -> Rewrite {
        let Some(header) = TcpPacket::parse(packet) else {
            return Rewrite::Untouched;
        };
        let rewrite = {
            let maps = self.maps.read().unwrap();
            let outgoing = Flow {
                addr: header.src,
                proxy_port: header.src_port,
                target_port: header.dst_port,
            };
            let returning = Flow {
                addr: header.dst,
                proxy_port: header.dst_port,
                target_port: header.src_port,
            };
            if let Some(entry) = maps.by_local.get(&outgoing)
                && header.dst == header.src
            {
                Rewrite::ToServer {
                    local: header.src,
                    client: entry.peer,
                }
            } else if let Some(entry) = maps.by_client.get(&returning)
                && header.src == entry.peer
            {
                Rewrite::ToProxy { local: entry.peer }
            } else {
                Rewrite::Untouched
            }
        };
        match rewrite {
            Rewrite::ToServer { client, .. } => header.set_source(packet, client),
            Rewrite::ToProxy { local } => header.set_destination(packet, local),
            Rewrite::Untouched => return rewrite,
        }
        header.write_checksums(packet);
        rewrite
    }
}

/// What [`NatTable::rewrite`] did to a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rewrite {
    Untouched,
    /// The proxy's packet now carries the client as its source. `local` is the
    /// address of this machine it is addressed to.
    ToServer {
        local: IpAddr,
        client: IpAddr,
    },
    /// The server's reply to the client is now addressed to the proxy at `local`.
    ToProxy {
        local: IpAddr,
    },
}

/// Where the addresses and the TCP header of a packet are.
struct TcpPacket {
    /// The length of the IPv4 header, or `None` for IPv6, whose header is fixed.
    ipv4_header_len: Option<usize>,
    src: IpAddr,
    dst: IpAddr,
    src_port: u16,
    dst_port: u16,
}

const TCP: u8 = 6;
const IPV6_HEADER_LEN: usize = 40;

impl TcpPacket {
    fn parse(packet: &[u8]) -> Option<Self> {
        match packet.first()? >> 4 {
            4 => Self::parse_ipv4(packet),
            6 => Self::parse_ipv6(packet),
            _ => None,
        }
    }

    fn parse_ipv4(packet: &[u8]) -> Option<Self> {
        if packet.len() < 20 {
            return None;
        }
        let header_len = usize::from(packet[0] & 0x0f) * 4;
        if header_len < 20 || packet.len() < header_len + 20 || packet[9] != TCP {
            return None;
        }
        // A fragment other than the first has no TCP header; leave all fragments alone.
        let fragment = u16::from_be_bytes([packet[6], packet[7]]);
        if fragment & 0x3fff != 0 {
            return None;
        }
        let tcp = &packet[header_len..];
        Some(Self {
            ipv4_header_len: Some(header_len),
            src: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]).into(),
            dst: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]).into(),
            src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
            dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        })
    }

    /// A packet with extension headers, fragments among them, is left alone:
    /// the local connection this program rewrites never carries any.
    fn parse_ipv6(packet: &[u8]) -> Option<Self> {
        if packet.len() < IPV6_HEADER_LEN + 20 || packet[6] != TCP {
            return None;
        }
        let address = |at: usize| {
            let octets: [u8; 16] = packet[at..at + 16].try_into().unwrap();
            IpAddr::from(Ipv6Addr::from(octets))
        };
        let tcp = &packet[IPV6_HEADER_LEN..];
        Some(Self {
            ipv4_header_len: None,
            src: address(8),
            dst: address(24),
            src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
            dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        })
    }

    fn set_source(&self, packet: &mut [u8], addr: IpAddr) {
        self.set_address(packet, addr, 12, 8);
    }

    fn set_destination(&self, packet: &mut [u8], addr: IpAddr) {
        self.set_address(packet, addr, 16, 24);
    }

    /// The table is keyed by the packet's own addresses, so what it yields is
    /// of the packet's family.
    fn set_address(&self, packet: &mut [u8], addr: IpAddr, at_v4: usize, at_v6: usize) {
        match addr {
            IpAddr::V4(v4) => packet[at_v4..at_v4 + 4].copy_from_slice(&v4.octets()),
            IpAddr::V6(v6) => packet[at_v6..at_v6 + 16].copy_from_slice(&v6.octets()),
        }
    }

    /// Recomputes the checksums from scratch. A packet captured on its way out
    /// may still be waiting for the network card to fill its checksums in, so
    /// there is no valid old value to adjust incrementally.
    fn write_checksums(&self, packet: &mut [u8]) {
        let (tcp_at, addresses) = match self.ipv4_header_len {
            Some(header_len) => {
                packet[10] = 0;
                packet[11] = 0;
                let ip_sum = fold(sum(&packet[..header_len], 0));
                packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
                (header_len, 12..20)
            }
            // IPv6 has no header checksum.
            None => (IPV6_HEADER_LEN, 8..40),
        };
        let tcp_len = packet.len() - tcp_at;
        packet[tcp_at + 16] = 0;
        packet[tcp_at + 17] = 0;
        let pseudo_header = sum(&packet[addresses], 0) + u64::from(TCP) + tcp_len as u64;
        let tcp_sum = fold(sum(&packet[tcp_at..], pseudo_header));
        packet[tcp_at + 16..tcp_at + 18].copy_from_slice(&tcp_sum.to_be_bytes());
    }
}

fn sum(data: &[u8], mut acc: u64) -> u64 {
    let (pairs, remainder) = data.as_chunks::<2>();
    for pair in pairs {
        acc += u64::from(u16::from_be_bytes(*pair));
    }
    if let [last] = remainder {
        acc += u64::from(*last) << 8;
    }
    acc
}

fn fold(mut acc: u64) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
    const CLIENT: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 24);
    const LOCAL6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xa, 0, 0, 0, 0, 0x10);
    const CLIENT6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xbbbb, 1, 0, 0, 0, 5);
    const TARGET_PORT: u16 = 443;
    const PROXY_PORT: u16 = 50123;

    fn packet(
        src: Ipv4Addr,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p[32] = 0x50;
        p[33] = 0x18;
        p[40..].copy_from_slice(payload);
        p
    }

    /// A correct checksum makes the one's-complement sum of the covered bytes all ones.
    fn checksums_valid(p: &[u8]) -> bool {
        let ip_ok = fold(sum(&p[..20], 0)) == 0;
        let mut acc = sum(&p[12..20], 0);
        acc += 6 + (p.len() - 20) as u64;
        let tcp_ok = fold(sum(&p[20..], acc)) == 0;
        ip_ok && tcp_ok
    }

    fn packet6(
        src: Ipv6Addr,
        src_port: u16,
        dst: Ipv6Addr,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut p = vec![0u8; 40 + 20 + payload.len()];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        p[6] = 6;
        p[7] = 64;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p[40..42].copy_from_slice(&src_port.to_be_bytes());
        p[42..44].copy_from_slice(&dst_port.to_be_bytes());
        p[52] = 0x50;
        p[53] = 0x18;
        p[60..].copy_from_slice(payload);
        p
    }

    fn checksum6_valid(p: &[u8]) -> bool {
        let acc = sum(&p[8..40], 0) + 6 + (p.len() - 40) as u64;
        fold(sum(&p[40..], acc)) == 0
    }

    fn table() -> (NatTable, Registration) {
        let table = NatTable::new();
        let reg = table
            .register(LOCAL.into(), PROXY_PORT, TARGET_PORT, CLIENT.into())
            .unwrap();
        (table, reg)
    }

    fn table6() -> NatTable {
        let table = NatTable::new();
        table
            .register(LOCAL6.into(), PROXY_PORT, TARGET_PORT, CLIENT6.into())
            .unwrap();
        table
    }

    #[test]
    fn ipv6_packet_to_the_server_takes_the_client_as_its_source() {
        let table = table6();
        for payload in [&b""[..], b"x", b"hello"] {
            let mut p = packet6(LOCAL6, PROXY_PORT, LOCAL6, TARGET_PORT, payload);
            assert_eq!(
                table.rewrite(&mut p),
                Rewrite::ToServer {
                    local: LOCAL6.into(),
                    client: CLIENT6.into()
                }
            );
            assert_eq!(p[8..24], CLIENT6.octets());
            assert_eq!(p[24..40], LOCAL6.octets());
            assert_eq!(&p[60..], payload);
            assert!(checksum6_valid(&p), "payload {payload:?}");
        }
    }

    #[test]
    fn ipv6_reply_to_the_client_is_turned_back_to_the_proxy() {
        let table = table6();
        let mut p = packet6(LOCAL6, TARGET_PORT, CLIENT6, PROXY_PORT, b"reply");
        assert_eq!(
            table.rewrite(&mut p),
            Rewrite::ToProxy {
                local: LOCAL6.into()
            }
        );
        assert_eq!(p[8..24], LOCAL6.octets());
        assert_eq!(p[24..40], LOCAL6.octets());
        assert!(checksum6_valid(&p));
    }

    #[test]
    fn ipv6_packets_that_are_not_plain_tcp_are_left_alone() {
        let table = table6();
        let good = packet6(LOCAL6, PROXY_PORT, LOCAL6, TARGET_PORT, b"hello");
        let mut extension_header = good.clone();
        extension_header[6] = 44;
        let other_port = packet6(LOCAL6, 40000, LOCAL6, TARGET_PORT, b"a");
        for mut p in [extension_header, other_port, good[..50].to_vec()] {
            let original = p.clone();
            assert_eq!(table.rewrite(&mut p), Rewrite::Untouched);
            assert_eq!(p, original);
        }
    }

    #[test]
    fn checksum_matches_a_known_header() {
        // The worked example from RFC 1071 section 3.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(fold(sum(&data, 0)), !0xddf2);
    }

    #[test]
    fn packet_to_the_server_takes_the_client_as_its_source() {
        let (table, _reg) = table();
        for payload in [&b""[..], b"x", b"hello"] {
            let mut p = packet(LOCAL, PROXY_PORT, LOCAL, TARGET_PORT, payload);
            assert_ne!(table.rewrite(&mut p), Rewrite::Untouched);
            assert_eq!(p[12..16], CLIENT.octets());
            assert_eq!(p[16..20], LOCAL.octets());
            assert_eq!(&p[40..], payload);
            assert!(checksums_valid(&p), "payload {payload:?}");
        }
    }

    #[test]
    fn reply_to_the_client_is_turned_back_to_the_proxy() {
        let (table, _reg) = table();
        let mut p = packet(LOCAL, TARGET_PORT, CLIENT, PROXY_PORT, b"reply");
        assert_ne!(table.rewrite(&mut p), Rewrite::Untouched);
        assert_eq!(p[12..16], LOCAL.octets());
        assert_eq!(p[16..20], LOCAL.octets());
        assert!(checksums_valid(&p));
    }

    #[test]
    fn unrelated_traffic_on_the_target_port_is_left_alone() {
        let (table, _reg) = table();
        let other_client = Ipv4Addr::new(8, 8, 8, 8);
        let cases = [
            // Another local program talking to the server.
            packet(LOCAL, 40000, LOCAL, TARGET_PORT, b"a"),
            // The server replying to a client who connected directly.
            packet(LOCAL, TARGET_PORT, other_client, PROXY_PORT, b"b"),
            // The same client address on a port that is not registered.
            packet(LOCAL, TARGET_PORT, CLIENT, 40000, b"c"),
            // A reply to the client that does not come from this host's address.
            packet(
                Ipv4Addr::new(10, 9, 9, 9),
                TARGET_PORT,
                CLIENT,
                PROXY_PORT,
                b"d",
            ),
        ];
        for original in cases {
            let mut p = original.clone();
            assert_eq!(table.rewrite(&mut p), Rewrite::Untouched);
            assert_eq!(p, original);
        }
    }

    #[test]
    fn malformed_and_non_tcp_packets_are_left_alone() {
        let (table, _reg) = table();
        let good = packet(LOCAL, PROXY_PORT, LOCAL, TARGET_PORT, b"hello");

        let mut udp = good.clone();
        udp[9] = 17;
        let mut fragment = good.clone();
        fragment[6] = 0x20;
        let mut ipv6 = good.clone();
        ipv6[0] = 0x60;
        let mut bad_header_len = good.clone();
        bad_header_len[0] = 0x4f;

        for mut p in [
            udp,
            fragment,
            ipv6,
            bad_header_len,
            good[..30].to_vec(),
            vec![],
        ] {
            let original = p.clone();
            assert_eq!(table.rewrite(&mut p), Rewrite::Untouched);
            assert_eq!(p, original);
        }
    }

    #[test]
    fn ip_options_are_skipped() {
        let (table, _reg) = table();
        let plain = packet(LOCAL, PROXY_PORT, LOCAL, TARGET_PORT, b"hi");
        let mut p = Vec::new();
        p.extend_from_slice(&plain[..20]);
        p.extend_from_slice(&[1, 1, 1, 1]);
        p.extend_from_slice(&plain[20..]);
        p[0] = 0x46;
        assert_ne!(table.rewrite(&mut p), Rewrite::Untouched);
        assert_eq!(p[12..16], CLIENT.octets());
        assert!(fold(sum(&p[..24], 0)) == 0);
    }

    #[test]
    fn unregistering_stops_the_rewriting() {
        let (table, reg) = table();
        table.unregister(&reg);
        assert_eq!(table.len(), 0);
        let mut p = packet(LOCAL, PROXY_PORT, LOCAL, TARGET_PORT, b"hello");
        assert_eq!(table.rewrite(&mut p), Rewrite::Untouched);
    }

    #[test]
    fn a_stale_unregister_does_not_remove_the_port_s_new_owner() {
        let (table, old) = table();
        table.unregister(&old);
        let newer = Ipv4Addr::new(1, 2, 3, 4);
        let _new = table
            .register(LOCAL.into(), PROXY_PORT, TARGET_PORT, newer.into())
            .unwrap();
        table.unregister(&old);
        let mut p = packet(LOCAL, PROXY_PORT, LOCAL, TARGET_PORT, b"hello");
        assert_ne!(table.rewrite(&mut p), Rewrite::Untouched);
        assert_eq!(p[12..16], newer.octets());
    }

    #[test]
    fn a_clashing_registration_is_refused() {
        let (table, _reg) = table();
        assert_eq!(
            table
                .register(
                    LOCAL.into(),
                    PROXY_PORT,
                    TARGET_PORT,
                    Ipv4Addr::new(1, 2, 3, 4).into()
                )
                .unwrap_err(),
            PortInUse
        );
        // A second local address presenting the same client and port.
        assert_eq!(
            table
                .register(
                    Ipv4Addr::new(10, 0, 0, 2).into(),
                    PROXY_PORT,
                    TARGET_PORT,
                    CLIENT.into()
                )
                .unwrap_err(),
            PortInUse
        );
        assert!(
            table
                .register(LOCAL.into(), PROXY_PORT + 1, TARGET_PORT, CLIENT.into())
                .is_ok()
        );
    }
}
