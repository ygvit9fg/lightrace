//! The fast part: send probes for all TTLs without waiting, then match the answers.

use crate::icmp::{self, Kind};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io::{self, ErrorKind};
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::thread;
use std::time::{Duration, Instant};

/// Small pause between probes so routers do not rate-limit us.
const SEND_GAP: Duration = Duration::from_millis(5);

#[derive(Clone, Copy)]
pub struct Answer {
    pub from: Ipv4Addr,
    pub rtt: Duration,
    pub kind: Kind,
}

pub struct Hop {
    pub ttl: u8,
    /// One entry per probe; `None` means no answer in time.
    pub probes: Vec<Option<Answer>>,
}

impl Hop {
    pub fn answers(&self) -> impl Iterator<Item = &Answer> {
        self.probes.iter().flatten()
    }

    /// Lowest RTT: the least distorted by queues and busy routers.
    pub fn best_rtt_ms(&self) -> Option<f64> {
        self.answers()
            .map(|a| a.rtt.as_secs_f64() * 1000.0)
            .reduce(f64::min)
    }

    /// Unique addresses that answered (load balancing can give several).
    pub fn addresses(&self) -> Vec<Ipv4Addr> {
        let mut list: Vec<Ipv4Addr> = Vec::new();
        for a in self.answers() {
            if !list.contains(&a.from) {
                list.push(a.from);
            }
        }
        list
    }
}

#[derive(Default, Clone)]
struct Probe {
    sent: Option<Instant>,
    answer: Option<Answer>,
}

/// Index of the first probe that reached the end of the path.
fn final_probe(probes: &[Probe]) -> Option<usize> {
    probes
        .iter()
        .position(|p| matches!(p.answer, Some(a) if a.kind != Kind::TimeExceeded))
}

/// True when the destination answered and nothing before it is still missing.
fn complete(probes: &[Probe], attempts: usize) -> bool {
    final_probe(probes).is_some_and(|i| {
        let end = (i / attempts + 1) * attempts;
        probes[..end].iter().all(|p| p.answer.is_some())
    })
}

/// Reads answers until `until`, or earlier if the trace is complete.
fn collect(
    socket: &Socket,
    ident: u16,
    probes: &mut [Probe],
    attempts: usize,
    until: Instant,
) -> io::Result<()> {
    let mut buf = [MaybeUninit::new(0u8); 1500];
    while !complete(probes, attempts) {
        let left = until.saturating_duration_since(Instant::now());
        if left < Duration::from_millis(1) {
            // A near-zero socket timeout could mean "block forever".
            thread::sleep(left);
            break;
        }
        socket.set_read_timeout(Some(left))?;
        let (len, peer) = match socket.recv_from(&mut buf) {
            Ok(received) => received,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let now = Instant::now();
        // SAFETY: the whole buffer was initialised with zeros above.
        let data: Vec<u8> = buf[..len].iter().map(|b| unsafe { b.assume_init() }).collect();

        let Some(reply) = icmp::parse_reply(&data) else { continue };
        if reply.ident != ident {
            continue; // someone else's ping
        }
        let Some(from) = peer.as_socket_ipv4().map(|s| *s.ip()) else { continue };
        let Some(probe) = probes.get_mut(usize::from(reply.seq)) else { continue };
        if let (Some(sent), None) = (probe.sent, probe.answer) {
            probe.answer = Some(Answer { from, rtt: now - sent, kind: reply.kind });
        }
    }
    Ok(())
}

pub fn run(dest: Ipv4Addr, max_hops: u8, attempts: u8, timeout: Duration) -> io::Result<Vec<Hop>> {
    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
    let ident = std::process::id() as u16;
    let target = SockAddr::from(SocketAddrV4::new(dest, 0));
    let attempts = usize::from(attempts);
    let mut probes = vec![Probe::default(); usize::from(max_hops) * attempts];

    for seq in 0..probes.len() {
        // Do not probe beyond the destination once we know where it is.
        if final_probe(&probes).is_some_and(|i| seq / attempts > i / attempts) {
            break;
        }
        socket.set_ttl((seq / attempts + 1) as u32)?;
        probes[seq].sent = Some(Instant::now());
        socket.send_to(&icmp::echo_request(ident, seq as u16), &target)?;
        collect(&socket, ident, &mut probes, attempts, Instant::now() + SEND_GAP)?;
    }
    collect(&socket, ident, &mut probes, attempts, Instant::now() + timeout)?;

    let last_ttl = final_probe(&probes).map_or(usize::from(max_hops), |i| i / attempts + 1);
    Ok(probes
        .chunks(attempts)
        .take(last_ttl)
        .enumerate()
        .map(|(i, group)| Hop {
            ttl: (i + 1) as u8,
            probes: group.iter().map(|p| p.answer).collect(),
        })
        .collect())
}
