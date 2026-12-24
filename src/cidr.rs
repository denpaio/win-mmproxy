use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// An IPv4 or IPv6 network in CIDR notation. A bare address is a host route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, canonical(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                mask_v4(u32::from(net), self.prefix) == mask_v4(u32::from(ip), self.prefix)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                mask_v6(u128::from(net), self.prefix) == mask_v6(u128::from(ip), self.prefix)
            }
            _ => false,
        }
    }
}

/// An IPv4 network, used as the pool IPv6 clients are mapped into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr4 {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

impl Cidr4 {
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        mask_v4(u32::from(self.network), self.prefix) == mask_v4(u32::from(ip), self.prefix)
    }
}

/// Treats an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) as the IPv4 address it carries.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

fn mask_v4(value: u32, prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        value & (u32::MAX << (32 - u32::from(prefix)))
    }
}

fn mask_v6(value: u128, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        value & (u128::MAX << (128 - u32::from(prefix)))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct CidrParseError(pub String);

impl fmt::Display for CidrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Cidr {
    type Err = CidrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || CidrParseError(s.to_string());
        let (addr, prefix) = match s.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (s, None),
        };
        let addr: IpAddr = addr.trim().parse().map_err(|_| err())?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p.trim().parse::<u8>().map_err(|_| err())?,
            None => max,
        };
        if prefix > max {
            return Err(err());
        }
        // `contains` compares an IPv4-mapped address as the IPv4 address it carries.
        match canonical(addr) {
            v4 @ IpAddr::V4(_) if addr.is_ipv6() && prefix >= 96 => Ok(Cidr {
                addr: v4,
                prefix: prefix - 96,
            }),
            _ => Ok(Cidr { addr, prefix }),
        }
    }
}

impl FromStr for Cidr4 {
    type Err = CidrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || CidrParseError(s.to_string());
        let (addr, prefix) = s.split_once('/').ok_or_else(err)?;
        let addr: Ipv4Addr = addr.trim().parse().map_err(|_| err())?;
        let prefix: u8 = prefix.trim().parse().map_err(|_| err())?;
        if prefix > 32 {
            return Err(err());
        }
        Ok(Cidr4 {
            network: Ipv4Addr::from(mask_v4(u32::from(addr), prefix)),
            prefix,
        })
    }
}

/// Maps an IPv6 client into `pool`, the same address every time for the same /64.
///
/// A server that only listens on IPv4 cannot be shown an IPv6 peer, so the
/// client is given a fallback address. Hashing the /64 rather than the full
/// address keeps one household on one fallback address while its privacy addresses rotate.
pub fn map_ipv6(client: Ipv6Addr, pool: Cidr4) -> Ipv4Addr {
    let subnet = (u128::from(client) >> 64) as u64;
    let host_bits = 32 - u32::from(pool.prefix);
    let base = u32::from(pool.network);
    if host_bits < 2 {
        return pool.network;
    }
    // Skip the all-zeros and all-ones host parts.
    let usable = (1u64 << host_bits) - 2;
    let offset = (mix(subnet) % usable) as u32 + 1;
    Ipv4Addr::from(base | offset)
}

/// SplitMix64 finaliser: spreads adjacent /64s across the pool.
fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn contains_matches_inside_and_rejects_outside() {
        let net: Cidr = "103.123.131.0/28".parse().unwrap();
        assert!(net.contains(ip("103.123.131.1")));
        assert!(net.contains(ip("103.123.131.15")));
        assert!(!net.contains(ip("103.123.131.16")));
        assert!(!net.contains(ip("2001:db8::1")));
    }

    #[test]
    fn bare_address_is_a_host_route() {
        let net: Cidr = "192.0.2.7".parse().unwrap();
        assert!(net.contains(ip("192.0.2.7")));
        assert!(!net.contains(ip("192.0.2.8")));
    }

    #[test]
    fn ipv4_mapped_peer_matches_an_ipv4_network() {
        let net: Cidr = "192.0.2.0/24".parse().unwrap();
        assert!(net.contains(ip("::ffff:192.0.2.9")));
    }

    #[test]
    fn a_network_written_in_ipv4_mapped_form_matches_ipv4_peers() {
        let host: Cidr = "::ffff:192.0.2.9".parse().unwrap();
        assert!(host.contains(ip("192.0.2.9")));
        assert!(!host.contains(ip("192.0.2.10")));
        let net: Cidr = "::ffff:192.0.2.0/120".parse().unwrap();
        assert!(net.contains(ip("192.0.2.200")));
        assert!(!net.contains(ip("192.0.3.1")));
    }

    #[test]
    fn zero_prefix_matches_everything_in_its_family() {
        let net: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(net.contains(ip("8.8.8.8")));
        assert!(!net.contains(ip("2001:db8::1")));
    }

    #[test]
    fn ipv6_network_matches() {
        let net: Cidr = "2001:db8:1::/48".parse().unwrap();
        assert!(net.contains(ip("2001:db8:1:ffff::1")));
        assert!(!net.contains(ip("2001:db8:2::1")));
    }

    #[test]
    fn rejects_malformed_input() {
        assert!("192.0.2.0/33".parse::<Cidr>().is_err());
        assert!("not-an-address".parse::<Cidr>().is_err());
        assert!("192.0.2.0".parse::<Cidr4>().is_err());
    }

    #[test]
    fn ipv6_mapping_is_stable_per_subnet_and_stays_in_the_pool() {
        let pool: Cidr4 = "100.64.0.0/10".parse().unwrap();
        let a = map_ipv6("2001:db8:aaaa:1::1".parse().unwrap(), pool);
        let b = map_ipv6("2001:db8:aaaa:1:dead:beef:0:9".parse().unwrap(), pool);
        let c = map_ipv6("2001:db8:aaaa:2::1".parse().unwrap(), pool);
        assert_eq!(a, b, "same /64 maps to the same fallback address");
        assert_ne!(a, c, "neighbouring /64s map apart");
        for addr in [a, c] {
            assert!(pool.contains(addr));
            assert_ne!(addr, pool.network);
        }
    }

    #[test]
    fn pool_network_is_normalised() {
        let pool: Cidr4 = "100.64.3.9/10".parse().unwrap();
        assert_eq!(pool.network, Ipv4Addr::new(100, 64, 0, 0));
    }
}
