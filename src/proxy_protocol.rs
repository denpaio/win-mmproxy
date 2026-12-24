//! Parser for the PROXY protocol header, versions 1 and 2.
//!
//! Specification: <https://www.haproxy.org/download/3.2/doc/proxy-protocol.txt>

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::text;

const V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
const V1_PREFIX: &[u8] = b"PROXY ";
/// The specification caps a version 1 line at 107 bytes including CRLF.
const V1_MAX_LEN: usize = 107;
/// Version 2 allows 65535 bytes of addresses and TLVs; nothing a load balancer
/// sends in practice comes close, and a cap bounds what an untrusted peer can
/// make us buffer.
pub const MAX_HEADER_LEN: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// More bytes are needed before the header can be judged.
    Incomplete,
    /// A complete header occupying `len` bytes. `source` is the original client,
    /// or `None` when the sender asked for the connection's own addresses to be
    /// used (`LOCAL` in version 2, `UNKNOWN` in version 1), as health checks do.
    Header {
        len: usize,
        source: Option<SocketAddr>,
    },
    Invalid(Reason),
}

/// Why bytes that should have been a header were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    NotAHeader,
    V1NoLineEnding,
    V1NotAscii,
    V1FieldCount,
    V1UnknownProtocol,
    V1SourceAddress,
    V2VersionNumber,
    V2TooLarge,
    V2TooShort,
    V2UnknownCommand,
    V2UnknownFamily,
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::NotAHeader => text!(
                "it did not start with a PROXY protocol header",
                "開頭不是 PROXY protocol 標頭",
                "先頭が PROXY protocol ヘッダーではありませんでした"
            ),
            Self::V1NoLineEnding => text!(
                "its version 1 header has no line ending",
                "第 1 版標頭沒有換行結尾",
                "バージョン 1 のヘッダーに行末がありません"
            ),
            Self::V1NotAscii => text!(
                "its version 1 header is not plain text",
                "第 1 版標頭不是純文字",
                "バージョン 1 のヘッダーがプレーン テキストではありません"
            ),
            Self::V1FieldCount => text!(
                "its version 1 header has the wrong number of fields",
                "第 1 版標頭的欄位數不對",
                "バージョン 1 のヘッダーのフィールド数が正しくありません"
            ),
            Self::V1UnknownProtocol => text!(
                "its version 1 header names an unknown protocol",
                "第 1 版標頭的協定名稱無法辨識",
                "バージョン 1 のヘッダーが示すプロトコルを認識できません"
            ),
            Self::V1SourceAddress => text!(
                "its version 1 header has a malformed source address",
                "第 1 版標頭的來源位址格式有誤",
                "バージョン 1 のヘッダーの送信元アドレスの形式が正しくありません"
            ),
            Self::V2VersionNumber => text!(
                "its header carries the version 2 signature with a different version number",
                "標頭帶著第 2 版的簽章，版本號卻不是 2",
                "ヘッダーにバージョン 2 のシグネチャがありますが、バージョン番号が 2 ではありません"
            ),
            Self::V2TooLarge => text!(
                "its version 2 header is larger than win-mmproxy accepts",
                "第 2 版標頭超過 win-mmproxy 接受的大小",
                "バージョン 2 のヘッダーが win-mmproxy の受け付ける大きさを超えています"
            ),
            Self::V2TooShort => text!(
                "its version 2 header is too short for its address family",
                "第 2 版標頭的長度不足以容納它宣告的位址",
                "バージョン 2 のヘッダーが、示しているアドレスの種類に対して短すぎます"
            ),
            Self::V2UnknownCommand => text!(
                "its version 2 header has an unknown command",
                "第 2 版標頭的指令無法辨識",
                "バージョン 2 のヘッダーのコマンドを認識できません"
            ),
            Self::V2UnknownFamily => text!(
                "its version 2 header has an unknown address family or protocol",
                "第 2 版標頭的位址種類或協定無法辨識",
                "バージョン 2 のヘッダーのアドレスの種類またはプロトコルを認識できません"
            ),
        };
        f.write_str(&message)
    }
}

pub fn parse(buf: &[u8]) -> Parsed {
    if is_prefix_match(buf, &V2_SIGNATURE) {
        if buf.len() < V2_SIGNATURE.len() {
            return Parsed::Incomplete;
        }
        return parse_v2(buf);
    }
    if is_prefix_match(buf, V1_PREFIX) {
        if buf.len() < V1_PREFIX.len() {
            return Parsed::Incomplete;
        }
        return parse_v1(buf);
    }
    Parsed::Invalid(Reason::NotAHeader)
}

/// True while `buf` could still turn out to start with `pattern`.
fn is_prefix_match(buf: &[u8], pattern: &[u8]) -> bool {
    let n = buf.len().min(pattern.len());
    buf[..n] == pattern[..n]
}

fn parse_v1(buf: &[u8]) -> Parsed {
    let window = &buf[..buf.len().min(V1_MAX_LEN)];
    let Some(end) = window.windows(2).position(|w| w == b"\r\n") else {
        return if buf.len() >= V1_MAX_LEN {
            Parsed::Invalid(Reason::V1NoLineEnding)
        } else {
            Parsed::Incomplete
        };
    };
    let len = end + 2;
    let Ok(line) = std::str::from_utf8(&buf[..end]) else {
        return Parsed::Invalid(Reason::V1NotAscii);
    };
    let mut fields = line.split(' ');
    fields.next(); // "PROXY"
    let family = fields.next().unwrap_or("");
    if family == "UNKNOWN" {
        return Parsed::Header { len, source: None };
    }
    let (Some(src), Some(_dst), Some(src_port), Some(_dst_port), None) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return Parsed::Invalid(Reason::V1FieldCount);
    };
    let ip: Option<IpAddr> = match family {
        "TCP4" => src.parse::<Ipv4Addr>().ok().map(IpAddr::V4),
        "TCP6" => src.parse::<Ipv6Addr>().ok().map(IpAddr::V6),
        _ => return Parsed::Invalid(Reason::V1UnknownProtocol),
    };
    let (Some(ip), Ok(port)) = (ip, src_port.parse::<u16>()) else {
        return Parsed::Invalid(Reason::V1SourceAddress);
    };
    Parsed::Header {
        len,
        source: Some(SocketAddr::new(ip, port)),
    }
}

fn parse_v2(buf: &[u8]) -> Parsed {
    const FIXED: usize = 16;
    if buf.len() < FIXED {
        return Parsed::Incomplete;
    }
    let version = buf[12] >> 4;
    let command = buf[12] & 0x0f;
    let (family, protocol) = (buf[13] >> 4, buf[13] & 0x0f);
    let payload = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    if version != 2 {
        return Parsed::Invalid(Reason::V2VersionNumber);
    }
    let len = FIXED + payload;
    if len > MAX_HEADER_LEN {
        return Parsed::Invalid(Reason::V2TooLarge);
    }
    if buf.len() < len {
        return Parsed::Incomplete;
    }
    let body = &buf[FIXED..len];
    match command {
        // The specification has a receiver ignore the family of a LOCAL header.
        0 => Parsed::Header { len, source: None },
        1 if family > 3 || protocol > 2 => Parsed::Invalid(Reason::V2UnknownFamily),
        1 => match family {
            1 if body.len() >= 12 => {
                let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
                let port = u16::from_be_bytes([body[8], body[9]]);
                Parsed::Header {
                    len,
                    source: Some(SocketAddr::new(IpAddr::V4(ip), port)),
                }
            }
            2 if body.len() >= 36 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&body[..16]);
                let port = u16::from_be_bytes([body[32], body[33]]);
                Parsed::Header {
                    len,
                    source: Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)),
                }
            }
            1 | 2 => Parsed::Invalid(Reason::V2TooShort),
            // AF_UNSPEC and AF_UNIX carry no address we can show the server.
            _ => Parsed::Header { len, source: None },
        },
        _ => Parsed::Invalid(Reason::V2UnknownCommand),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2(command: u8, family_proto: u8, body: &[u8]) -> Vec<u8> {
        let mut out = V2_SIGNATURE.to_vec();
        out.push(0x20 | command);
        out.push(family_proto);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn v2_tcp4() -> Vec<u8> {
        let mut body = vec![198, 51, 100, 24, 10, 0, 0, 5];
        body.extend_from_slice(&51234u16.to_be_bytes());
        body.extend_from_slice(&7000u16.to_be_bytes());
        v2(1, 0x11, &body)
    }

    #[test]
    fn v1_tcp4() {
        let buf = b"PROXY TCP4 198.51.100.24 10.0.0.5 51234 443\r\nhello";
        assert_eq!(
            parse(buf),
            Parsed::Header {
                len: buf.len() - 5,
                source: Some("198.51.100.24:51234".parse().unwrap()),
            }
        );
    }

    #[test]
    fn v1_tcp6() {
        let buf = b"PROXY TCP6 2001:db8::1 2001:db8::2 4000 443\r\n";
        assert_eq!(
            parse(buf),
            Parsed::Header {
                len: buf.len(),
                source: Some("[2001:db8::1]:4000".parse().unwrap()),
            }
        );
    }

    #[test]
    fn v1_unknown_keeps_the_connection_addresses() {
        let buf = b"PROXY UNKNOWN\r\n";
        assert_eq!(
            parse(buf),
            Parsed::Header {
                len: buf.len(),
                source: None
            }
        );
    }

    #[test]
    fn v1_waits_for_the_line_ending() {
        assert_eq!(parse(b"PRO"), Parsed::Incomplete);
        assert_eq!(parse(b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2"), Parsed::Incomplete);
    }

    #[test]
    fn v1_rejects_a_line_that_never_ends() {
        let buf = [b"PROXY TCP4 ".as_slice(), &[b'1'; 120]].concat();
        assert!(matches!(parse(&buf), Parsed::Invalid(_)));
    }

    #[test]
    fn v1_rejects_malformed_fields() {
        for line in [
            &b"PROXY TCP4 999.1.1.1 10.0.0.5 1 2\r\n"[..],
            b"PROXY TCP4 1.2.3.4 10.0.0.5 70000 2\r\n",
            b"PROXY TCP4 1.2.3.4 10.0.0.5 1\r\n",
            b"PROXY TCP4 1.2.3.4 10.0.0.5 1 2 3\r\n",
            b"PROXY UDP4 1.2.3.4 10.0.0.5 1 2\r\n",
            b"PROXY TCP4 2001:db8::1 10.0.0.5 1 2\r\n",
        ] {
            assert!(matches!(parse(line), Parsed::Invalid(_)), "{line:?}");
        }
    }

    #[test]
    fn v2_tcp4_with_trailing_payload() {
        let mut buf = v2_tcp4();
        let len = buf.len();
        buf.extend_from_slice(b"payload");
        assert_eq!(
            parse(&buf),
            Parsed::Header {
                len,
                source: Some("198.51.100.24:51234".parse().unwrap()),
            }
        );
    }

    #[test]
    fn v2_tcp6() {
        let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let mut body = src.octets().to_vec();
        body.extend_from_slice(&dst.octets());
        body.extend_from_slice(&4000u16.to_be_bytes());
        body.extend_from_slice(&7000u16.to_be_bytes());
        let buf = v2(1, 0x21, &body);
        assert_eq!(
            parse(&buf),
            Parsed::Header {
                len: buf.len(),
                source: Some("[2001:db8::1]:4000".parse().unwrap()),
            }
        );
    }

    #[test]
    fn v2_skips_tlvs_after_the_addresses() {
        let mut buf = v2_tcp4();
        let tlv = [0x04u8, 0x00, 0x03, 1, 2, 3];
        let payload = 12 + tlv.len();
        buf[14..16].copy_from_slice(&(payload as u16).to_be_bytes());
        buf.extend_from_slice(&tlv);
        assert_eq!(
            parse(&buf),
            Parsed::Header {
                len: 16 + payload,
                source: Some("198.51.100.24:51234".parse().unwrap()),
            }
        );
    }

    #[test]
    fn v2_local_keeps_the_connection_addresses() {
        let buf = v2(0, 0x00, &[]);
        assert_eq!(
            parse(&buf),
            Parsed::Header {
                len: 16,
                source: None
            }
        );
    }

    #[test]
    fn v2_waits_for_every_byte() {
        let buf = v2_tcp4();
        for cut in 1..buf.len() {
            assert_eq!(parse(&buf[..cut]), Parsed::Incomplete, "cut at {cut}");
        }
    }

    #[test]
    fn v2_rejects_bad_headers() {
        let mut wrong_version = v2_tcp4();
        wrong_version[12] = 0x11;
        assert!(matches!(parse(&wrong_version), Parsed::Invalid(_)));

        let mut unknown_command = v2_tcp4();
        unknown_command[12] = 0x2f;
        assert!(matches!(parse(&unknown_command), Parsed::Invalid(_)));

        let short_addresses = v2(1, 0x11, &[1, 2, 3, 4]);
        assert!(matches!(parse(&short_addresses), Parsed::Invalid(_)));

        for family_proto in [0x41, 0xf1, 0x13, 0x1f] {
            let mut unknown_family = v2_tcp4();
            unknown_family[13] = family_proto;
            assert_eq!(
                parse(&unknown_family),
                Parsed::Invalid(Reason::V2UnknownFamily)
            );
        }

        let mut oversized = v2_tcp4();
        oversized[14..16].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(matches!(parse(&oversized), Parsed::Invalid(_)));
    }

    #[test]
    fn rejects_anything_else() {
        assert!(matches!(parse(b"GET / HTTP/1.1\r\n"), Parsed::Invalid(_)));
        assert!(matches!(parse(b"\x00"), Parsed::Invalid(_)));
    }

    #[test]
    fn empty_input_is_incomplete() {
        assert_eq!(parse(b""), Parsed::Incomplete);
    }
}
