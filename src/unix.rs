//! Linux and macOS: send all probes on one raw socket, then match the answers.

use super::{Answer, Hop, SEND_GAP};
use crate::icmp::{self, Kind};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io::{self, ErrorKind};
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::{Duration, Instant};

pub(super) const TICK: Duration = Duration::from_millis(50);

#[derive(Default, Clone)]
pub(super) struct Probe {
    pub(super) sent: Option<Instant>,
    pub(super) answer: Option<Answer>,
}

/// Index of the first probe that reached the end of the path.
pub(super) fn final_probe(probes: &[Probe]) -> Option<usize> {
    probes
        .iter()
        .position(|p| matches!(p.answer, Some(a) if a.kind != Kind::TimeExceeded))
}

/// True when the destination answered and nothing before it is still missing.
pub(super) fn complete(probes: &[Probe], attempts: usize) -> bool {
    final_probe(probes).is_some_and(|i| {
        let end = (i / attempts + 1) * attempts;
        probes[..end].iter().all(|p| p.answer.is_some())
    })
}

/// The current state of the trace, one entry per hop.
pub(super) fn snapshot(probes: &[Probe], attempts: usize, timeout: Duration, finished: bool) -> Vec<Hop> {
    let max = probes.len() / attempts;
    let last_ttl = final_probe(probes).map_or(max, |i| i / attempts + 1);
    probes
        .chunks(attempts)
        .take(last_ttl)
        .enumerate()
        .map(|(i, group)| Hop {
            ttl: (i + 1) as u8,
            done: finished
                || group.iter().all(|p| {
                    p.answer.is_some() || p.sent.is_some_and(|sent| sent.elapsed() >= timeout)
                }),
            probes: group.iter().map(|p| p.answer).collect(),
        })
        .collect()
}

struct Tracer<'a> {
    socket: Socket,
    v6: bool,
    ident: u16,
    attempts: usize,
    timeout: Duration,
    probes: Vec<Probe>,
    updates: &'a Sender<Vec<Hop>>,
}

impl Tracer<'_> {
    fn publish(&self, finished: bool) {
        let state = snapshot(&self.probes, self.attempts, self.timeout, finished);
        // The receiver only disappears when the program is exiting.
        let _ = self.updates.send(state);
    }

    /// Reads answers until `until`, or earlier if the trace is complete.
    fn collect(&mut self, until: Instant) -> io::Result<()> {
        let mut buf = [MaybeUninit::new(0u8); 1500];
        while !complete(&self.probes, self.attempts) {
            let left = until.saturating_duration_since(Instant::now());
            if left < Duration::from_millis(1) {
                // A near-zero socket timeout could mean "block forever".
                thread::sleep(left);
                break;
            }
            // Wake up regularly so that silent hops are reported in time.
            self.socket.set_read_timeout(Some(left.min(TICK)))?;
            let (len, peer) = match self.socket.recv_from(&mut buf) {
                Ok(received) => received,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    self.publish(false);
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            let now = Instant::now();
            // SAFETY: the whole buffer was initialised with zeros above.
            let data: Vec<u8> = buf[..len].iter().map(|b| unsafe { b.assume_init() }).collect();

            let parsed = if self.v6 {
                icmp::parse_reply_v6(&data)
            } else {
                icmp::parse_reply(&data)
            };
            let Some(reply) = parsed else { continue };
            if reply.ident != self.ident {
                continue; // someone else's ping
            }
            let Some(from) = peer.as_socket().map(|s| s.ip()) else { continue };
            let Some(probe) = self.probes.get_mut(usize::from(reply.seq)) else { continue };
            if let (Some(sent), None) = (probe.sent, probe.answer) {
                probe.answer = Some(Answer { from, rtt: now - sent, kind: reply.kind });
                self.publish(false);
            }
        }
        Ok(())
    }
}

pub fn run(
    dest: IpAddr,
    max_hops: u8,
    attempts: u8,
    timeout: Duration,
    updates: &Sender<Vec<Hop>>,
) -> io::Result<()> {
    let attempts = usize::from(attempts);
    let v6 = dest.is_ipv6();
    let socket = if v6 {
        Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))?
    } else {
        Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?
    };
    let mut tracer = Tracer {
        socket,
        v6,
        ident: std::process::id() as u16,
        attempts,
        timeout,
        probes: vec![Probe::default(); usize::from(max_hops) * attempts],
        updates,
    };
    let target = SockAddr::from(SocketAddr::new(dest, 0));

    for seq in 0..tracer.probes.len() {
        // Do not probe beyond the destination once we know where it is.
        if final_probe(&tracer.probes).is_some_and(|i| seq / attempts > i / attempts) {
            break;
        }
        let ttl = (seq / attempts + 1) as u32;
        if v6 {
            tracer.socket.set_unicast_hops_v6(ttl)?;
        } else {
            tracer.socket.set_ttl(ttl)?;
        }
        tracer.probes[seq].sent = Some(Instant::now());
        let packet = icmp::echo_request(tracer.ident, seq as u16, v6);
        tracer.socket.send_to(&packet, &target)?;
        tracer.collect(Instant::now() + SEND_GAP)?;
    }
    tracer.collect(Instant::now() + timeout)?;
    tracer.publish(true);
    Ok(())
}
