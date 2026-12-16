//! Plain-language notes about each hop.

use crate::icmp::Kind;
use crate::trace::Hop;
use std::net::IpAddr;

const JUMP_MS: f64 = 40.0;

pub const INTRO_TCP: &str = "How it works (TCP mode): like the classic traceroute, but every probe \
is a TCP connection attempt (SYN) with a growing TTL. Routers still answer with Time Exceeded. \
The destination answers with SYN-ACK (port open) or RST (port closed); both prove it was \
reached. Firewalls usually let web ports through, so this often works when ping is blocked.";

pub const INTRO: &str = "How it works: every IP packet has a TTL counter. Each router lowers \
it by 1, and the router that hits 0 drops the packet and reports back (ICMP Time Exceeded). \
Sending TTL = 1, 2, 3... reveals the routers one by one.";

fn address_note(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            if v4.is_private() {
                Some("Private address: not routed on the internet, so this router sits inside one network.")
            } else if a == 100 && (64..128).contains(&b) {
                Some("Carrier-grade NAT range: your provider shares public addresses between customers.")
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            if first & 0xFFC0 == 0xFE80 {
                Some("Link-local address (fe80::/10): valid on one network segment only, so a router right next to you.")
            } else if first & 0xFE00 == 0xFC00 {
                Some("Unique local address (fc00::/7): the IPv6 version of private addresses, not routed on the internet.")
            } else {
                None
            }
        }
    }
}

/// A delay jump can only be judged once a later hop has answered.
pub fn needs_later(hops: &[Hop], index: usize) -> bool {
    let previous = hops[..index].iter().rev().find_map(Hop::best_rtt_ms);
    let jump = matches!(
        (previous, hops[index].best_rtt_ms()),
        (Some(prev), Some(now)) if now - prev > JUMP_MS
    );
    jump && hops[index + 1..].iter().all(|h| h.best_rtt_ms().is_none())
}

pub fn hop(hops: &[Hop], index: usize) -> String {
    let current = &hops[index];
    let later = &hops[index + 1..];

    let primary = current.addresses().first().copied();
    let Some(first) = primary.and_then(|ip| current.answers().find(|a| a.from == ip)) else {
        return if later.iter().any(|h| h.answers().next().is_some()) {
            "No answer, but later hops replied, so traffic passes through. This router \
             just does not send (or limits) ICMP replies."
                .into()
        } else {
            "No answer. A firewall may be dropping the probes, or the path ends here.".into()
        };
    };

    let mut notes = vec![match first.kind {
        Kind::TimeExceeded => "A router: TTL ran out here and it reported back.".to_string(),
        Kind::EchoReply => "Destination reached: it answered the ping itself.".to_string(),
        Kind::Unreachable => "Destination Unreachable: the path is blocked here.".to_string(),
        Kind::TcpOpen => {
            "Destination reached: the TCP handshake succeeded, so the port is open.".to_string()
        }
        Kind::TcpClosed => "Destination reached: it refused the connection (port closed), \
                            which still proves the path works."
            .to_string(),
    }];
    if current.ttl == 1 && crate::lookup::is_local(first.from) {
        notes.push("Private address: most likely your own router, the gateway of your network.".into());
    } else {
        notes.extend(address_note(first.from).map(String::from));
    }

    let reached_here = current.answers().any(|a| a.kind.is_destination());
    let expired_here = current.answers().any(|a| a.kind == Kind::TimeExceeded);
    if reached_here && expired_here {
        notes.push(
            "Some probes reached the destination here while others expired at a router: \
             different connections took routes of different length (load balancing)."
                .into(),
        );
    } else if current.addresses().len() > 1 {
        notes.push("Several addresses answered: traffic is likely load-balanced.".into());
    }

    let previous = hops[..index].iter().rev().find_map(Hop::best_rtt_ms);
    if let (Some(prev), Some(now)) = (previous, current.best_rtt_ms()) {
        if now - prev > JUMP_MS {
            let next = later.iter().find_map(Hop::best_rtt_ms);
            notes.push(if next.is_some_and(|n| n < now - JUMP_MS / 2.0) {
                "High delay here but not further on: this router is slow to reply, \
                 the link itself is probably fine."
                    .into()
            } else {
                format!(
                    "Delay grew by {:.0} ms: possibly a long-distance link or congestion.",
                    now - prev
                )
            });
        }
    }
    notes.join(" ")
}

fn range(first: u8, last: u8) -> String {
    if first == last {
        format!("Hop {first}")
    } else {
        format!("Hops {first}-{last}")
    }
}

/// An analysis of the whole trace. `label` names the network an address belongs to.
pub fn summary(hops: &[Hop], label: &dyn Fn(IpAddr) -> Option<String>, tcp: bool) -> Vec<String> {
    let mut lines = Vec::new();
    let Some(last) = hops.last() else { return lines };

    // 1. Did we arrive?
    if last.answers().any(|a| a.kind.is_destination()) {
        let ms = last
            .answers()
            .filter(|a| a.kind.is_destination())
            .map(|a| a.rtt.as_secs_f64() * 1000.0)
            .reduce(f64::min)
            .unwrap_or(0.0);
        lines.push(format!(
            "The destination was reached at hop {} (about {ms:.0} ms away).",
            last.ttl
        ));
        if last.answers().any(|a| a.kind == Kind::TcpOpen) {
            lines.push(
                "The TCP port is open: a real connection could be made, not just a ping.".into(),
            );
        } else if last.answers().any(|a| a.kind == Kind::TcpClosed) {
            lines.push(
                "The machine answered, but refused the connection: nothing listens on this \
                 port. Try another one with -p."
                    .into(),
            );
        }
    } else if let Some(a) = last.answers().find(|a| a.kind == Kind::Unreachable) {
        lines.push(format!(
            "{} reported that the destination cannot be reached (hop {}). \
             There is no route to it or something filters it.",
            a.from, last.ttl
        ));
    } else {
        lines.push(format!(
            "The destination did not answer within {} hops.",
            hops.len()
        ));
    }

    // 2. Which networks the traffic crossed.
    let mut groups: Vec<(String, u8, u8)> = Vec::new();
    for hop in hops {
        if let Some(answer) = hop.answers().next() {
            let name = label(answer.from).unwrap_or_else(|| "unknown network".into());
            match groups.last_mut() {
                Some(g) if g.0 == name => g.2 = hop.ttl,
                _ => groups.push((name, hop.ttl, hop.ttl)),
            }
        }
    }
    for i in 1..groups.len() {
        groups[i - 1].2 = groups[i].1 - 1;
    }
    if let Some(g) = groups.last_mut() {
        g.2 = last.ttl;
    }
    if groups.len() > 1 {
        let path: Vec<String> = groups
            .iter()
            .map(|(name, a, b)| format!("{name} ({})", range(*a, *b).to_lowercase()))
            .collect();
        lines.push(format!("Your traffic crossed: {}.", path.join(" -> ")));
    }

    // 3. Silent hops, grouped. The cause depends on what comes after them.
    let ending = if tcp {
        "A firewall may drop TCP packets to this port, or the host is down. \
         Try another port with -p."
    } else {
        "Either the destination ignores ping, or a firewall drops the probes near the end \
         of the path. ICMP alone cannot tell which: a site can work perfectly while ignoring \
         ping. Try TCP mode with -T."
    };
    let silent = |h: &Hop| h.answers().next().is_none();
    let mut i = 0;
    while i < hops.len() {
        if !silent(&hops[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < hops.len() && silent(&hops[i]) {
            i += 1;
        }
        let name = range(hops[start].ttl, hops[i - 1].ttl);
        lines.push(if i < hops.len() {
            format!(
                "{name} did not answer, but later hops did, so your traffic passes through \
                 normally. Those routers are set not to send ICMP Time Exceeded, or to limit \
                 it. This is common and harmless."
            )
        } else {
            format!(
                "{name} did not answer and neither did the destination. {ending}"
            )
        });
    }

    // 4. Hops that answered only some probes.
    let partial: Vec<String> = hops
        .iter()
        .filter(|h| {
            let got = h.answers().count();
            got > 0 && got < h.probes.len()
        })
        .map(|h| format!("{} ({}/{})", h.ttl, h.answers().count(), h.probes.len()))
        .collect();
    if !partial.is_empty() {
        lines.push(format!(
            "Some probes were lost at hop {}. Routers often rate-limit ICMP replies, which is \
             harmless. Real packet loss would also show up on every hop after it.",
            partial.join(", ")
        ));
    }

    // 5. The biggest delay jump between answering hops.
    let timed: Vec<(&Hop, f64)> = hops
        .iter()
        .filter_map(|h| h.best_rtt_ms().map(|ms| (h, ms)))
        .collect();
    let biggest = timed
        .windows(2)
        .map(|w| (w[0].0, w[1].0, w[1].1 - w[0].1))
        .max_by(|a, b| a.2.total_cmp(&b.2));
    if let Some((from, to, jump)) = biggest.filter(|b| b.2 > JUMP_MS) {
        let end = timed.last().map_or(0.0, |t| t.1);
        let after = if end >= to.best_rtt_ms().unwrap_or(0.0) - 10.0 {
            "The delay stays high afterwards, so this is most likely real distance \
             (a long or undersea link), not congestion."
        } else {
            "The delay drops again later, so that router was just slow to answer; \
             the link itself is probably fine."
        };
        let place = match (
            from.answers().next().and_then(|a| label(a.from)),
            to.answers().next().and_then(|a| label(a.from)),
        ) {
            (Some(a), Some(b)) if a != b => format!(", where traffic moves from {a} to {b}"),
            _ => String::new(),
        };
        lines.push(format!(
            "Biggest delay jump: +{jump:.0} ms between hop {} and hop {}{place}. {after}",
            from.ttl, to.ttl
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::Answer;
    use std::time::Duration;

    fn hop(ttl: u8, answers: &[Option<(u8, u64, Kind)>]) -> Hop {
        Hop {
            ttl,
            done: true,
            probes: answers
                .iter()
                .map(|a| {
                    a.map(|(last_octet, ms, kind)| Answer {
                        from: IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, last_octet)),
                        rtt: Duration::from_millis(ms),
                        kind,
                    })
                })
                .collect(),
        }
    }

    fn no_labels(_: IpAddr) -> Option<String> {
        None
    }

    #[test]
    fn silent_middle_hops_are_harmless() {
        let hops = vec![
            hop(1, &[Some((1, 5, Kind::TimeExceeded))]),
            hop(2, &[None]),
            hop(3, &[Some((3, 9, Kind::EchoReply))]),
        ];
        let text = summary(&hops, &no_labels, false).join("\n");
        assert!(text.contains("reached at hop 3"));
        assert!(text.contains("Hop 2 did not answer, but later hops did"));
    }

    #[test]
    fn silent_end_is_reported_as_unclear() {
        let hops = vec![
            hop(1, &[Some((1, 5, Kind::TimeExceeded))]),
            hop(2, &[None]),
            hop(3, &[None]),
        ];
        let text = summary(&hops, &no_labels, false).join("\n");
        assert!(text.contains("did not answer within 3 hops"));
        assert!(text.contains("Hops 2-3 did not answer and neither did the destination"));
    }
}
