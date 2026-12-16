//! Plain-language notes about each hop.

use crate::icmp::Kind;
use crate::trace::Hop;
use std::collections::HashSet;
use std::net::IpAddr;

const JUMP_MS: f64 = 40.0;

pub const INTRO_TCP: &str = "How it works (TCP mode): like the classic traceroute, but every probe \
is a TCP connection attempt (SYN) with a growing TTL. Routers still answer with Time Exceeded. \
The destination answers with SYN-ACK (port open) or RST (port closed); both prove it was \
reached. Firewalls usually let web ports through, so this often works when ping is blocked.";

pub const INTRO: &str = "How it works: every IP packet has a TTL counter. Each router lowers \
it by 1, and the router that hits 0 drops the packet and reports back (ICMP Time Exceeded). \
Sending TTL = 1, 2, 3... reveals the routers one by one.";

/// Ideas that are explained once, the first time they appear in the output.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Term {
    Rtt,
    Icmp,
    Private,
    Cgnat,
    LinkLocal,
    UniqueLocal,
    LoadBalanced,
}

#[derive(Default)]
pub struct Seen(HashSet<Term>);

impl Seen {
    /// True only the first time a term is asked about.
    fn first(&mut self, term: Term) -> bool {
        self.0.insert(term)
    }
}

fn address_note(ip: IpAddr, seen: &mut Seen) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            if v4.is_private() {
                seen.first(Term::Private).then_some(
                    "Private address (10.x.x.x, 172.16-31.x.x or 192.168.x.x): reserved for internal \
                     networks and never routed on the internet. This router sits inside one network.",
                )
            } else if a == 100 && (64..128).contains(&b) {
                seen.first(Term::Cgnat).then_some(
                    "Carrier-grade NAT (CGNAT) range, 100.64.x.x: your provider shares public \
                     addresses between many customers, so this router is inside the provider's network.",
                )
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            if first & 0xFFC0 == 0xFE80 {
                seen.first(Term::LinkLocal).then_some(
                    "Link-local address (fe80::/10): valid on one network segment only, so a router \
                     right next to you.",
                )
            } else if first & 0xFE00 == 0xFC00 {
                seen.first(Term::UniqueLocal).then_some(
                    "Unique local address (fc00::/7): the IPv6 version of private addresses, never \
                     routed on the internet.",
                )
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

/// Notes for one hop. Ordinary routers get none: only what is worth knowing is said.
pub fn hop(hops: &[Hop], index: usize, seen: &mut Seen) -> Vec<String> {
    let mut notes = hop_notes(hops, index, seen);
    if hops[index].answers().next().is_some() && seen.first(Term::Rtt) {
        notes.push(
            "RTT is the round-trip time in milliseconds: how long a probe needs to reach this \
             router and for the answer to come back. Each hop is probed several times, hence \
             several values."
                .into(),
        );
    }
    notes
}

fn hop_notes(hops: &[Hop], index: usize, seen: &mut Seen) -> Vec<String> {
    let current = &hops[index];
    let later = &hops[index + 1..];
    let mut notes: Vec<String> = Vec::new();

    let primary = current.addresses().first().copied();
    let Some(first) = primary.and_then(|ip| current.answers().find(|a| a.from == ip)) else {
        // A run of silent hops is explained once, at its start.
        let run_continues = index > 0 && hops[index - 1].answers().next().is_none();
        if !run_continues {
            let icmp = if seen.first(Term::Icmp) {
                " (ICMP is the control protocol routers use to report problems.)"
            } else {
                ""
            };
            notes.push(if later.iter().any(|h| h.answers().next().is_some()) {
                format!(
                    "No answer, but later hops replied, so traffic passes through. This router is \
                     set not to send ICMP replies, or to limit them.{icmp}"
                )
            } else {
                "No answer, and nothing after it replied either: a firewall may be dropping the \
                 probes, or the path ends here."
                    .to_string()
            });
        }
        return notes;
    };

    match first.kind {
        Kind::TimeExceeded => {}
        Kind::EchoReply => notes.push("Destination reached: it answered the ping itself.".into()),
        Kind::Unreachable => {
            notes.push("Destination Unreachable: the path is blocked here.".into())
        }
        Kind::TcpOpen => notes.push(
            "Destination reached: the TCP handshake succeeded, so the port is open.".into(),
        ),
        Kind::TcpClosed => notes.push(
            "Destination reached: it refused the connection (port closed), which still proves \
             the path works."
                .into(),
        ),
    }

    if current.ttl == 1 && crate::lookup::is_local(first.from) {
        seen.first(Term::Private);
        notes.push(
            "Your own router, the gateway of your network. Its address is private: ranges like \
             192.168.x.x or 10.x.x.x are for internal networks and are never routed on the \
             internet."
                .into(),
        );
    } else if let Some(note) = address_note(first.from, seen) {
        notes.push(note.into());
    }

    let reached_here = current.answers().any(|a| a.kind.is_destination());
    let expired_here = current.answers().any(|a| a.kind == Kind::TimeExceeded);
    if reached_here && expired_here {
        notes.push(
            "Some probes reached the destination here while others expired at a router: \
             different connections took routes of different length (load balancing)."
                .into(),
        );
    } else if current.addresses().len() > 1 && seen.first(Term::LoadBalanced) {
        notes.push(
            "Several addresses answered at this hop. The network spreads connections over \
             several equal routes (load balancing), so probes took different paths. This is \
             normal and will show up on other hops too."
                .into(),
        );
    }

    let previous = hops[..index].iter().rev().find_map(Hop::best_rtt_ms);
    if let (Some(prev), Some(now)) = (previous, current.best_rtt_ms()) {
        if now - prev > JUMP_MS {
            let next = later.iter().find_map(Hop::best_rtt_ms);
            notes.push(if next.is_some_and(|n| n < now - JUMP_MS / 2.0) {
                "High delay here but not further on: this router is slow to reply, the link \
                 itself is probably fine."
                    .into()
            } else {
                format!(
                    "Delay grew by {:.0} ms: possibly a long-distance link or congestion.",
                    now - prev
                )
            });
        }
    }
    notes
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

/// Facts about the run itself, for the closing walkthrough.
pub struct Run {
    pub tcp: bool,
    pub port: u16,
    pub attempts: u8,
    pub timeout_ms: u64,
    pub elapsed_secs: f64,
    pub lookups: bool,
}

/// Explains how lightrace arrived at this particular result.
pub fn walkthrough(hops: &[Hop], run: &Run) -> Vec<String> {
    let mut lines = Vec::new();
    let Some(last) = hops.last() else { return lines };
    let sent: usize = hops.iter().map(|h| h.probes.len()).sum();
    let answered: usize = hops.iter().map(|h| h.answers().count()).sum();
    let lost = sent - answered;

    let probe = if run.tcp {
        format!("a TCP connection attempt (SYN) to port {}", run.port)
    } else {
        "a ping (ICMP echo request)".to_string()
    };
    lines.push(format!(
        "It sent {sent} probes for the {} hops shown ({} per hop), 5 ms apart and without waiting \
         for answers. Each probe is {probe} with its TTL set to 1, 2, 3, ... A few extra probes \
         for higher TTLs went out before the destination answered; they are ignored.",
        hops.len(),
        run.attempts
    ));

    let matching = if run.tcp {
        "the source port of the connection attempt"
    } else {
        "the sequence number of the ping"
    };
    lines.push(format!(
        "A router that sees the TTL reach 0 drops the probe and answers 'time exceeded'. That \
         answer quotes the start of our probe, so lightrace matched it to the right probe by \
         {matching}. The time between sending and answering is the RTT."
    ));
    lines.push(format!("{answered} probes got an answer, {lost} did not."));

    let end = last
        .answers()
        .map(|a| a.kind)
        .find(|k| k.is_destination() || *k == Kind::Unreachable);
    lines.push(match end {
        Some(Kind::EchoReply) => format!(
            "At TTL {} the destination itself answered the ping, so lightrace knew the path was \
             complete and ended the table there.",
            last.ttl
        ),
        Some(Kind::TcpOpen) => format!(
            "At TTL {} the destination completed the TCP handshake (SYN-ACK), so lightrace knew \
             the path was complete and ended the table there.",
            last.ttl
        ),
        Some(Kind::TcpClosed) => format!(
            "At TTL {} the destination answered with a reset (RST): the port is closed, but the \
             machine was reached, so lightrace ended the table there.",
            last.ttl
        ),
        Some(_) => format!(
            "At TTL {} something reported 'destination unreachable', so lightrace ended the \
             table there.",
            last.ttl
        ),
        None => format!(
            "The destination never answered, so lightrace went up to the limit of {} hops \
             (see -m).",
            hops.len()
        ),
    });

    let silent = hops.iter().filter(|h| h.answers().next().is_none()).count();
    if silent > 0 {
        let word = if silent == 1 { "hop" } else { "hops" };
        lines.push(format!(
            "{silent} {word} never answered. Every probe got {} ms, and all were waited for at \
             the same time, so silent hops cost one timeout in total, not one each.",
            run.timeout_ms
        ));
    }

    if run.lookups {
        lines.push(
            "Host names come from reverse DNS lookups, network owners from a whois query (Team \
             Cymru). Private addresses are never sent to the whois service."
                .into(),
        );
    }

    let waiting: f64 = hops
        .iter()
        .flat_map(|h| h.answers())
        .map(|a| a.rtt.as_secs_f64())
        .sum();
    let one_by_one = waiting + lost as f64 * run.timeout_ms as f64 / 1000.0;
    let extra = if lost > 0 {
        format!(" plus {} ms for each of the {lost} unanswered probes", run.timeout_ms)
    } else {
        String::new()
    };
    lines.push(format!(
        "Total time: {:.2} s. A traditional traceroute sends one probe at a time and would need \
         about {one_by_one:.1} s for the same result ({waiting:.1} s of waiting for answers{extra}).",
        run.elapsed_secs
    ));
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
