//! TCP mode (Linux and macOS): real connection attempts with a growing TTL.
//!
//! Routers on the way answer with ICMP Time Exceeded, which we match by our source port.
//! The destination answers the handshake itself: SYN-ACK (port open) or RST (port closed).

use super::sys::{complete, final_probe, snapshot, Probe, TICK};
use super::{Answer, Hop, SEND_GAP};
use crate::icmp::{self, Kind};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

/// What a connection attempt reported: the kind of answer and how long it took.
type Outcome = (usize, Option<(Kind, Duration)>);

struct TcpTracer<'a> {
    icmp: Socket,
    v6: bool,
    dest: IpAddr,
    port: u16,
    attempts: usize,
    timeout: Duration,
    probes: Vec<Probe>,
    /// Our source port -> number of the probe that used it.
    by_port: HashMap<u16, usize>,
    outcomes: Receiver<Outcome>,
    updates: &'a Sender<Vec<Hop>>,
}

impl TcpTracer<'_> {
    fn publish(&self, finished: bool) {
        let state = snapshot(&self.probes, self.attempts, self.timeout, finished);
        let _ = self.updates.send(state);
    }

    /// Collects answers until `until`, or earlier if the trace is complete.
    fn collect(&mut self, until: Instant) -> io::Result<()> {
        let mut buf = [MaybeUninit::new(0u8); 1500];
        while !complete(&self.probes, self.attempts) {
            // Answers from the handshake itself (the destination).
            let mut changed = false;
            while let Ok((seq, outcome)) = self.outcomes.try_recv() {
                if let (Some((kind, rtt)), Some(probe)) = (outcome, self.probes.get_mut(seq)) {
                    if probe.answer.is_none() {
                        probe.answer = Some(Answer { from: self.dest, rtt, kind });
                        changed = true;
                    }
                }
            }
            if changed {
                self.publish(false);
                continue;
            }

            let left = until.saturating_duration_since(Instant::now());
            if left < Duration::from_millis(1) {
                thread::sleep(left);
                break;
            }
            self.icmp.set_read_timeout(Some(left.min(TICK)))?;
            let (len, peer) = match self.icmp.recv_from(&mut buf) {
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

            let Some(quoted) = icmp::parse_quoted_tcp(&data, self.v6) else { continue };
            if quoted.dst_port != self.port {
                continue;
            }
            let Some(seq) = self.by_port.get(&quoted.src_port).copied() else { continue };
            let Some(from) = peer.as_socket().map(|s| s.ip()) else { continue };
            if let Some(probe) = self.probes.get_mut(seq) {
                if let (Some(sent), None) = (probe.sent, probe.answer) {
                    probe.answer = Some(Answer { from, rtt: now - sent, kind: quoted.kind });
                    self.publish(false);
                }
            }
        }
        Ok(())
    }
}

pub fn run_tcp(
    dest: IpAddr,
    port: u16,
    max_hops: u8,
    attempts: u8,
    timeout: Duration,
    updates: &Sender<Vec<Hop>>,
) -> io::Result<()> {
    let v6 = dest.is_ipv6();
    let (domain, any) = if v6 {
        (Domain::IPV6, IpAddr::V6(Ipv6Addr::UNSPECIFIED))
    } else {
        (Domain::IPV4, IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    };
    // Receiving ICMP errors needs a raw socket, hence root.
    let icmp_socket = if v6 {
        Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))?
    } else {
        Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?
    };

    let attempts = usize::from(attempts);
    let (tx, outcomes) = mpsc::channel::<Outcome>();
    let mut tracer = TcpTracer {
        icmp: icmp_socket,
        v6,
        dest,
        port,
        attempts,
        timeout,
        probes: vec![Probe::default(); usize::from(max_hops) * attempts],
        by_port: HashMap::new(),
        outcomes,
        updates,
    };
    let target = SockAddr::from(SocketAddr::new(dest, port));

    for seq in 0..tracer.probes.len() {
        // Do not probe beyond the destination once we know where it is.
        if final_probe(&tracer.probes).is_some_and(|i| seq / attempts > i / attempts) {
            break;
        }
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        let ttl = (seq / attempts + 1) as u32;
        if v6 {
            socket.set_unicast_hops_v6(ttl)?;
        } else {
            socket.set_ttl(ttl)?;
        }
        // Bind first, so that we know the source port before the SYN leaves.
        socket.bind(&SockAddr::from(SocketAddr::new(any, 0)))?;
        let local_port = socket
            .local_addr()?
            .as_socket()
            .map(|a| a.port())
            .ok_or_else(|| io::Error::new(ErrorKind::Other, "cannot read the local port"))?;
        tracer.by_port.insert(local_port, seq);

        let sent = Instant::now();
        tracer.probes[seq].sent = Some(sent);
        let (tx, target) = (tx.clone(), target.clone());
        thread::spawn(move || {
            let kind = match socket.connect_timeout(&target, timeout) {
                Ok(()) => Some(Kind::TcpOpen),
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => Some(Kind::TcpClosed),
                Err(_) => None,
            };
            let _ = tx.send((seq, kind.map(|k| (k, sent.elapsed()))));
        });
        tracer.collect(Instant::now() + SEND_GAP)?;
    }
    tracer.collect(Instant::now() + timeout)?;
    tracer.publish(true);
    Ok(())
}
