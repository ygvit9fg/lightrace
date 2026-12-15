//! Host names and network owners, fetched in the background while hops are printed.

use crate::asn;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

/// A hop is not held back longer than this.
const PATIENCE: Duration = Duration::from_millis(1500);

enum Found {
    Name(Ipv4Addr, Option<String>),
    Network(Ipv4Addr, Option<String>),
}

pub struct Lookups {
    enabled: bool,
    asked: HashMap<Ipv4Addr, Instant>,
    names: HashMap<Ipv4Addr, Option<String>>,
    networks: HashMap<Ipv4Addr, Option<String>>,
    found_tx: Sender<Found>,
    found_rx: Receiver<Found>,
    owners_tx: Sender<Ipv4Addr>,
}

/// Addresses that have no public owner and are never sent to the whois service.
pub fn is_local(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_private() || ip.is_loopback() || ip.is_link_local() || (a == 100 && (64..128).contains(&b))
}

impl Lookups {
    pub fn new(enabled: bool) -> Self {
        let (found_tx, found_rx) = mpsc::channel();
        let (owners_tx, owners_rx) = mpsc::channel::<Ipv4Addr>();
        let results = found_tx.clone();
        // One worker collects addresses into batches to spare the whois service.
        thread::spawn(move || {
            while let Ok(first) = owners_rx.recv() {
                thread::sleep(Duration::from_millis(30));
                let mut batch = vec![first];
                batch.extend(owners_rx.try_iter());
                let mut owners = asn::lookup(&batch);
                for ip in batch {
                    let _ = results.send(Found::Network(ip, owners.remove(&ip)));
                }
            }
        });
        Lookups {
            enabled,
            asked: HashMap::new(),
            names: HashMap::new(),
            networks: HashMap::new(),
            found_tx,
            found_rx,
            owners_tx,
        }
    }

    pub fn request(&mut self, ip: Ipv4Addr) {
        if !self.enabled || self.asked.contains_key(&ip) {
            return;
        }
        self.asked.insert(ip, Instant::now());
        let results = self.found_tx.clone();
        thread::spawn(move || {
            let name = dns_lookup::lookup_addr(&IpAddr::V4(ip)).ok();
            let _ = results.send(Found::Name(ip, name));
        });
        if is_local(ip) {
            self.networks.insert(ip, None);
        } else {
            let _ = self.owners_tx.send(ip);
        }
    }

    pub fn receive(&mut self) {
        for found in self.found_rx.try_iter() {
            match found {
                Found::Name(ip, name) => self.names.insert(ip, name),
                Found::Network(ip, owner) => self.networks.insert(ip, owner),
            };
        }
    }

    pub fn ready(&self, ip: Ipv4Addr) -> bool {
        !self.enabled
            || (self.names.contains_key(&ip) && self.networks.contains_key(&ip))
            || self.asked.get(&ip).is_some_and(|t| t.elapsed() >= PATIENCE)
    }

    pub fn name(&self, ip: Ipv4Addr) -> Option<&str> {
        self.names.get(&ip)?.as_deref()
    }

    pub fn network(&self, ip: Ipv4Addr) -> Option<&str> {
        self.networks.get(&ip)?.as_deref()
    }
}
