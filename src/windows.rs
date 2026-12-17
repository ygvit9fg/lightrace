//! Windows: the system ICMP API (used by `tracert`), IPv4 and IPv6, no administrator rights.
//! Each call blocks, so every probe gets its own thread.

use super::{Answer, Hop, SEND_GAP};
use crate::icmp::Kind;
use std::ffi::c_void;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::{Duration, Instant};

#[repr(C)]
struct IpOptions {
    ttl: u8,
    tos: u8,
    flags: u8,
    options_size: u8,
    options_data: *mut u8,
}

#[repr(C)]
struct EchoReply {
    address: u32,
    status: u32,
    round_trip_time: u32,
    data_size: u16,
    reserved: u16,
    data: *mut c_void,
    options: IpOptions,
}

/// `sockaddr_in6`, the way Windows lays it out (28 bytes).
#[repr(C)]
struct SockAddrIn6 {
    family: u16,
    port: u16,
    flow_info: u32,
    address: [u8; 16],
    scope_id: u32,
}

const AF_INET6: u16 = 23;

#[link(name = "iphlpapi")]
extern "system" {
    fn IcmpCreateFile() -> *mut c_void;
    fn Icmp6CreateFile() -> *mut c_void;
    fn IcmpCloseHandle(handle: *mut c_void) -> i32;
    fn IcmpSendEcho(
        handle: *mut c_void,
        destination: u32,
        request_data: *const u8,
        request_size: u16,
        options: *const IpOptions,
        reply_buffer: *mut c_void,
        reply_size: u32,
        timeout_ms: u32,
    ) -> u32;
    fn Icmp6SendEcho2(
        handle: *mut c_void,
        event: *mut c_void,
        apc_routine: *mut c_void,
        apc_context: *mut c_void,
        source: *const SockAddrIn6,
        destination: *const SockAddrIn6,
        request_data: *const u8,
        request_size: u16,
        options: *const IpOptions,
        reply_buffer: *mut c_void,
        reply_size: u32,
        timeout_ms: u32,
    ) -> u32;
}

const SUCCESS: u32 = 0;
const UNREACHABLE_FIRST: u32 = 11002;
const UNREACHABLE_LAST: u32 = 11005;
const TTL_EXPIRED: u32 = 11013;

/// Translates a Windows IP status code. `None` means "no useful answer".
fn kind_of(status: u32) -> Option<Kind> {
    match status {
        SUCCESS => Some(Kind::EchoReply),
        TTL_EXPIRED => Some(Kind::TimeExceeded),
        UNREACHABLE_FIRST..=UNREACHABLE_LAST => Some(Kind::Unreachable),
        _ => None,
    }
}

fn probe(dest: IpAddr, ttl: u8, timeout: Duration) -> io::Result<Option<Answer>> {
    match dest {
        IpAddr::V4(dest) => probe_v4(dest, ttl, timeout),
        IpAddr::V6(dest) => probe_v6(dest, ttl, timeout),
    }
}

fn options(ttl: u8) -> IpOptions {
    IpOptions {
        ttl,
        tos: 0,
        flags: 0,
        options_size: 0,
        options_data: std::ptr::null_mut(),
    }
}

fn probe_v4(dest: Ipv4Addr, ttl: u8, timeout: Duration) -> io::Result<Option<Answer>> {
    // SAFETY: no arguments; the result is checked below.
    let handle = unsafe { IcmpCreateFile() };
    if handle as isize == -1 {
        return Err(io::Error::last_os_error());
    }

    let data = *b"lightrace";
    let options = options(ttl);
    // u64 elements keep the buffer aligned for `EchoReply`.
    let mut buf = [0u64; 64];

    let start = Instant::now();
    // SAFETY: all pointers are valid for the given sizes during this blocking call.
    let count = unsafe {
        IcmpSendEcho(
            handle,
            u32::from_ne_bytes(dest.octets()),
            data.as_ptr(),
            data.len() as u16,
            &options,
            buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&buf) as u32,
            timeout.as_millis() as u32,
        )
    };
    let rtt = start.elapsed();
    // SAFETY: the handle is valid and not used afterwards.
    unsafe { IcmpCloseHandle(handle) };

    if count == 0 {
        return Ok(None); // timeout
    }
    // SAFETY: a non-zero count means the buffer starts with a filled `EchoReply`.
    let reply = unsafe { std::ptr::read(buf.as_ptr().cast::<EchoReply>()) };
    let Some(kind) = kind_of(reply.status) else { return Ok(None) };
    let from = Ipv4Addr::from(reply.address.to_ne_bytes());
    Ok(Some(Answer { from: IpAddr::V4(from), rtt, kind }))
}

fn probe_v6(dest: Ipv6Addr, ttl: u8, timeout: Duration) -> io::Result<Option<Answer>> {
    // SAFETY: no arguments; the result is checked below.
    let handle = unsafe { Icmp6CreateFile() };
    if handle as isize == -1 {
        return Err(io::Error::last_os_error());
    }

    let data = *b"lightrace";
    let options = options(ttl);
    let source = SockAddrIn6 { family: AF_INET6, port: 0, flow_info: 0, address: [0; 16], scope_id: 0 };
    let target = SockAddrIn6 {
        family: AF_INET6,
        port: 0,
        flow_info: 0,
        address: dest.octets(),
        scope_id: 0,
    };
    let mut buf = [0u64; 64];

    let start = Instant::now();
    // SAFETY: all pointers are valid for the given sizes during this blocking call.
    // Without an event or callback the call waits for the answer.
    let count = unsafe {
        Icmp6SendEcho2(
            handle,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &source,
            &target,
            data.as_ptr(),
            data.len() as u16,
            &options,
            buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&buf) as u32,
            timeout.as_millis() as u32,
        )
    };
    let rtt = start.elapsed();
    // SAFETY: the handle is valid and not used afterwards.
    unsafe { IcmpCloseHandle(handle) };

    if count == 0 {
        return Ok(None); // timeout
    }
    // The IPv6 reply is packed (no padding): port (2), flow info (4), address (16),
    // scope id (4), status (4), round-trip time (4). Reading bytes avoids alignment traps.
    // SAFETY: a non-zero count means the buffer starts with a filled reply of 34 bytes.
    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), 34) };
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&bytes[6..22]);
    let status = u32::from_le_bytes([bytes[26], bytes[27], bytes[28], bytes[29]]);
    let Some(kind) = kind_of(status) else { return Ok(None) };
    Ok(Some(Answer { from: IpAddr::V6(Ipv6Addr::from(octets)), rtt, kind }))
}

/// `None`: still waiting. `Some(None)`: timed out.
type Results = Vec<Option<Option<Answer>>>;

fn final_ttl(results: &Results, attempts: usize) -> Option<usize> {
    results
        .iter()
        .position(|r| matches!(r, Some(Some(a)) if a.kind != Kind::TimeExceeded))
        .map(|i| i / attempts + 1)
}

fn snapshot(results: &Results, attempts: usize) -> Vec<Hop> {
    let max = results.len() / attempts;
    results
        .chunks(attempts)
        .take(final_ttl(results, attempts).unwrap_or(max))
        .enumerate()
        .map(|(i, group)| Hop {
            ttl: (i + 1) as u8,
            done: group.iter().all(Option::is_some),
            probes: group.iter().map(|r| r.flatten()).collect(),
        })
        .collect()
}

pub fn run(
    dest: IpAddr,
    max_hops: u8,
    attempts: u8,
    timeout: Duration,
    updates: &Sender<Vec<Hop>>,
) -> io::Result<()> {
    let attempts = usize::from(attempts);
    let total = usize::from(max_hops) * attempts;
    let mut results: Results = vec![None; total];

    thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        let mut next = 0;
        let mut pending = 0;
        let mut next_send = Instant::now();
        loop {
            let end = final_ttl(&results, attempts).unwrap_or(usize::from(max_hops));
            let may_send = next < total && next / attempts < end;
            if may_send && Instant::now() >= next_send {
                let (tx, seq) = (tx.clone(), next);
                let ttl = (seq / attempts + 1) as u8;
                scope.spawn(move || {
                    let _ = tx.send((seq, probe(dest, ttl, timeout)));
                });
                next += 1;
                pending += 1;
                next_send = Instant::now() + SEND_GAP;
                continue;
            }
            // Finished when nothing is left to send or to wait for up to the destination.
            let needed = (end * attempts).min(total);
            if !may_send && (pending == 0 || results[..needed].iter().all(Option::is_some)) {
                break;
            }
            if let Ok((seq, result)) = rx.recv_timeout(SEND_GAP) {
                results[seq] = Some(result?);
                pending -= 1;
                let _ = updates.send(snapshot(&results, attempts));
            }
        }
        Ok::<(), io::Error>(())
    })?;

    let mut hops = snapshot(&results, attempts);
    hops.iter_mut().for_each(|h| h.done = true);
    let _ = updates.send(hops);
    Ok(())
}
