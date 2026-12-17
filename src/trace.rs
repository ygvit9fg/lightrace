//! Shared result types. The probing itself depends on the operating system.

use crate::icmp::Kind;
use std::net::IpAddr;
use std::time::Duration;

#[cfg(unix)]
#[path = "unix.rs"]
mod sys;

#[cfg(windows)]
#[path = "windows.rs"]
mod sys;

pub use sys::run;

#[cfg(unix)]
#[path = "tcp.rs"]
mod tcp;
#[cfg(unix)]
pub use tcp::run_tcp;

#[cfg(windows)]
pub fn run_tcp(
    _dest: IpAddr,
    _port: u16,
    _max_hops: u8,
    _attempts: u8,
    _timeout: Duration,
    _updates: &std::sync::mpsc::Sender<Vec<Hop>>,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "TCP mode needs raw sockets and is not available on Windows yet; use the default ICMP mode or run lightrace in WSL",
    ))
}

/// Small pause between probes so routers do not rate-limit us.
const SEND_GAP: Duration = Duration::from_millis(5);

#[derive(Clone, Copy)]
pub struct Answer {
    pub from: IpAddr,
    pub rtt: Duration,
    pub kind: Kind,
}

pub struct Hop {
    pub ttl: u8,
    /// True when nothing more is expected for this hop.
    pub done: bool,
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
    /// The destination comes first, then the address that answered most often.
    pub fn addresses(&self) -> Vec<IpAddr> {
        // (address, number of answers, did the destination itself answer?)
        let mut list: Vec<(IpAddr, usize, bool)> = Vec::new();
        for a in self.answers() {
            match list.iter_mut().find(|e| e.0 == a.from) {
                Some(entry) => entry.1 += 1,
                None => list.push((a.from, 1, a.kind.is_destination())),
            }
        }
        // The sort is stable, so ties keep the order in which answers arrived.
        list.sort_by(|a, b| b.2.cmp(&a.2).then(b.1.cmp(&a.1)));
        list.into_iter().map(|e| e.0).collect()
    }
}
