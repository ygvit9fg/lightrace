//! Building ICMP probes and parsing the answers.

const ECHO_REPLY: u8 = 0;
const DEST_UNREACHABLE: u8 = 3;
const ECHO_REQUEST: u8 = 8;
const TIME_EXCEEDED: u8 = 11;
// ICMPv6 uses different numbers for the same ideas.
const V6_DEST_UNREACHABLE: u8 = 1;
const V6_TIME_EXCEEDED: u8 = 3;
const V6_ECHO_REQUEST: u8 = 128;
const V6_ECHO_REPLY: u8 = 129;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A router on the way: TTL reached zero.
    TimeExceeded,
    /// The destination itself answered.
    EchoReply,
    /// Someone says the destination cannot be reached.
    Unreachable,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    pub kind: Kind,
    pub ident: u16,
    pub seq: u16,
}

/// Internet checksum (RFC 1071): one's complement of the one's complement sum.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        let low = *chunk.get(1).unwrap_or(&0);
        sum += u32::from(u16::from_be_bytes([chunk[0], low]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn echo_request(ident: u16, seq: u16, v6: bool) -> Vec<u8> {
    // type, code, checksum (2), identifier (2), sequence (2), payload
    let mut packet = vec![if v6 { V6_ECHO_REQUEST } else { ECHO_REQUEST }, 0, 0, 0];
    packet.extend_from_slice(&ident.to_be_bytes());
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(b"lightrace");
    // For ICMPv6 the operating system adds the checksum (it covers the addresses too).
    if !v6 {
        let sum = checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    packet
}

/// Length of an IPv4 header, taken from its IHL field.
fn ip_header_len(packet: &[u8]) -> Option<usize> {
    let len = usize::from(packet.first()? & 0x0F) * 4;
    (len >= 20).then_some(len)
}

/// Parses a raw IPv4 packet. Returns `None` for anything that is not an answer to a ping.
pub fn parse_reply(packet: &[u8]) -> Option<Reply> {
    let icmp = packet.get(ip_header_len(packet)?..)?;
    if icmp.len() < 8 {
        return None;
    }
    let (kind, echo) = match icmp[0] {
        ECHO_REPLY => (Kind::EchoReply, icmp),
        TIME_EXCEEDED | DEST_UNREACHABLE => {
            // Error messages quote our original IP header + first 8 bytes of ICMP.
            let inner = icmp.get(8..)?;
            if *inner.get(9)? != 1 {
                return None; // the quoted packet was not ICMP
            }
            let start = ip_header_len(inner)?;
            let original = inner.get(start..start + 8)?;
            if original[0] != ECHO_REQUEST {
                return None;
            }
            let kind = if icmp[0] == TIME_EXCEEDED {
                Kind::TimeExceeded
            } else {
                Kind::Unreachable
            };
            (kind, original)
        }
        _ => return None,
    };
    Some(Reply {
        kind,
        ident: u16::from_be_bytes([echo[4], echo[5]]),
        seq: u16::from_be_bytes([echo[6], echo[7]]),
    })
}

/// Parses an ICMPv6 message. Unlike IPv4, raw IPv6 sockets deliver it without the IP header.
pub fn parse_reply_v6(packet: &[u8]) -> Option<Reply> {
    if packet.len() < 8 {
        return None;
    }
    let (kind, echo) = match packet[0] {
        V6_ECHO_REPLY => (Kind::EchoReply, packet),
        V6_TIME_EXCEEDED | V6_DEST_UNREACHABLE => {
            // The quoted packet starts with our 40-byte IPv6 header.
            let inner = packet.get(8..)?;
            if *inner.get(6)? != 58 {
                return None; // next header is not ICMPv6
            }
            let original = inner.get(40..48)?;
            if original[0] != V6_ECHO_REQUEST {
                return None;
            }
            let kind = if packet[0] == V6_TIME_EXCEEDED {
                Kind::TimeExceeded
            } else {
                Kind::Unreachable
            };
            (kind, original)
        }
        _ => return None,
    };
    Some(Reply {
        kind,
        ident: u16::from_be_bytes([echo[4], echo[5]]),
        seq: u16::from_be_bytes([echo[6], echo[7]]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip_packet(payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45; // IPv4, 20-byte header
        p[9] = 1; // protocol: ICMP
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn checksum_of_a_valid_packet_is_zero() {
        assert_eq!(checksum(&echo_request(7, 3, false)), 0);
    }

    #[test]
    fn parses_time_exceeded() {
        let mut icmp = vec![TIME_EXCEEDED, 0, 0, 0, 0, 0, 0, 0];
        icmp.extend(ip_packet(&echo_request(42, 5, false)));
        let expected = Reply { kind: Kind::TimeExceeded, ident: 42, seq: 5 };
        assert_eq!(parse_reply(&ip_packet(&icmp)), Some(expected));
    }

    #[test]
    fn parses_ipv6_time_exceeded() {
        let mut inner = vec![0u8; 40];
        inner[6] = 58; // next header: ICMPv6
        inner.extend(echo_request(42, 5, true));
        let mut icmp = vec![V6_TIME_EXCEEDED, 0, 0, 0, 0, 0, 0, 0];
        icmp.extend(inner);
        let expected = Reply { kind: Kind::TimeExceeded, ident: 42, seq: 5 };
        assert_eq!(parse_reply_v6(&icmp), Some(expected));
        assert_eq!(parse_reply_v6(&echo_request(1, 1, true)), None);
    }

    #[test]
    fn ignores_garbage_and_our_own_requests() {
        assert_eq!(parse_reply(&[]), None);
        assert_eq!(parse_reply(&[0x45, 0, 0]), None);
        assert_eq!(parse_reply(&ip_packet(&echo_request(1, 1, false))), None);
    }
}
