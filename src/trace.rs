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
        "TCP mode is not supported on Windows yet",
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
    pub fn addresses(&self) -> Vec<IpAddr> {
        let mut list: Vec<IpAddr> = Vec::new();
        for a in self.answers() {
            if !list.contains(&a.from) {
                list.push(a.from);
            }
        }
        list
    }
}
