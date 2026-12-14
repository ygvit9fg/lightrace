//! Windows: the system ICMP API (used by `tracert`), no administrator rights needed.
//! Each call blocks, so every probe gets its own thread.

use super::{Answer, Hop, SEND_GAP};
use crate::icmp::Kind;
use std::ffi::c_void;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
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

#[link(name = "iphlpapi")]
extern "system" {
    fn IcmpCreateFile() -> *mut c_void;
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
}

const SUCCESS: u32 = 0;
const UNREACHABLE_FIRST: u32 = 11002;
const UNREACHABLE_LAST: u32 = 11005;
const TTL_EXPIRED: u32 = 11013;

fn probe(dest: Ipv4Addr, ttl: u8, timeout: Duration) -> io::Result<Option<Answer>> {
    // SAFETY: no arguments; the result is checked below.
    let handle = unsafe { IcmpCreateFile() };
    if handle as isize == -1 {
        return Err(io::Error::last_os_error());
    }

    let data = *b"lightrace";
    let options = IpOptions {
        ttl,
        tos: 0,
        flags: 0,
        options_size: 0,
        options_data: std::ptr::null_mut(),
    };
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
    let kind = match reply.status {
        SUCCESS => Kind::EchoReply,
        TTL_EXPIRED => Kind::TimeExceeded,
        UNREACHABLE_FIRST..=UNREACHABLE_LAST => Kind::Unreachable,
        _ => return Ok(None),
    };
    let from = Ipv4Addr::from(reply.address.to_ne_bytes());
    Ok(Some(Answer { from, rtt, kind }))
}

pub fn run(dest: Ipv4Addr, max_hops: u8, attempts: u8, timeout: Duration) -> io::Result<Vec<Hop>> {
    // Lowest TTL at which the path is known to end.
    let last = AtomicUsize::new(usize::from(max_hops));

    let mut hops = thread::scope(|scope| {
        let mut pending = Vec::new();
        for ttl in 1..=max_hops {
            if usize::from(ttl) > last.load(Ordering::Relaxed) {
                break;
            }
            let handles: Vec<_> = (0..attempts)
                .map(|_| {
                    let last = &last;
                    let handle = scope.spawn(move || {
                        let result = probe(dest, ttl, timeout);
                        if matches!(&result, Ok(Some(a)) if a.kind != Kind::TimeExceeded) {
                            last.fetch_min(usize::from(ttl), Ordering::Relaxed);
                        }
                        result
                    });
                    thread::sleep(SEND_GAP);
                    handle
                })
                .collect();
            pending.push((ttl, handles));
        }

        pending
            .into_iter()
            .map(|(ttl, handles)| {
                let probes = handles
                    .into_iter()
                    .map(|h| h.join().expect("probe thread panicked"))
                    .collect::<io::Result<Vec<_>>>()?;
                Ok(Hop { ttl, probes })
            })
            .collect::<io::Result<Vec<Hop>>>()
    })?;

    hops.truncate(last.load(Ordering::Relaxed));
    Ok(hops)
}
