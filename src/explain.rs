//! Plain-language notes about each hop.

use crate::icmp::Kind;
use crate::trace::Hop;
use std::net::Ipv4Addr;

const JUMP_MS: f64 = 40.0;

pub const INTRO: &str = "How it works: every IP packet has a TTL counter. Each router lowers \
it by 1, and the router that hits 0 drops the packet and reports back (ICMP Time Exceeded). \
Sending TTL = 1, 2, 3... reveals the routers one by one.";

fn address_note(ip: Ipv4Addr) -> Option<&'static str> {
    let [a, b, ..] = ip.octets();
    if ip.is_private() {
        Some("Private address: a device inside your home, office or provider network.")
    } else if a == 100 && (64..128).contains(&b) {
        Some("Carrier-grade NAT range: your provider shares public addresses between customers.")
    } else {
        None
    }
}

pub fn hop(hops: &[Hop], index: usize) -> String {
    let current = &hops[index];
    let later = &hops[index + 1..];

    let Some(first) = current.answers().next() else {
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
    }];
    notes.extend(address_note(first.from).map(String::from));

    if current.addresses().len() > 1 {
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
