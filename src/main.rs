mod asn;
mod explain;
// On Windows the system builds and parses packets, so most of this module is unused.
#[cfg_attr(windows, allow(dead_code))]
mod icmp;
mod lookup;
mod status;
mod trace;

use std::io::{ErrorKind, IsTerminal};
use std::net::{IpAddr, ToSocketAddrs};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use lookup::Lookups;
use status::Status;
use trace::Hop;

const USAGE: &str = "lightrace - a fast traceroute that explains itself

Usage: lightrace [OPTIONS] <host>   (Linux and macOS need sudo)

Options:
  -e, --explain         explain every hop
  -m, --max-hops <N>    maximum TTL, 1-64 (default 30)
  -a, --attempts <N>    probes per hop, 1-10 (default 3)
  -t, --timeout <MS>    wait after the last probe (default 1000)
  -T, --tcp             probe with TCP connection attempts (Linux and macOS)
  -p, --port <N>        TCP port (default 443)
  -4, --ipv4            use IPv4 only
  -6, --ipv6            use IPv6 only
  -n, --no-dns          no name and network owner lookups
  -h, --help            show this help";

#[derive(Clone, Copy)]
enum Family {
    Auto,
    V4,
    V6,
}

struct Options {
    tcp: bool,
    port: u16,
    family: Family,
    target: String,
    max_hops: u8,
    attempts: u8,
    timeout: Duration,
    explain: bool,
    dns: bool,
}

fn number(value: Option<String>, flag: &str, min: u64, max: u64) -> Result<u64, String> {
    value
        .and_then(|v| v.parse().ok())
        .filter(|n| (min..=max).contains(n))
        .ok_or_else(|| format!("{flag} needs a number from {min} to {max}"))
}

/// `Ok(None)` means the user asked for help.
fn parse_args() -> Result<Option<Options>, String> {
    let mut o = Options {
        tcp: false,
        port: 443,
        family: Family::Auto,
        target: String::new(),
        max_hops: 30,
        attempts: 3,
        timeout: Duration::from_millis(1000),
        explain: false,
        dns: true,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "-e" | "--explain" => o.explain = true,
            "-n" | "--no-dns" => o.dns = false,
            "-T" | "--tcp" => o.tcp = true,
            "-p" | "--port" => o.port = number(args.next(), &arg, 1, 65535)? as u16,
            "-4" | "--ipv4" => o.family = Family::V4,
            "-6" | "--ipv6" => o.family = Family::V6,
            "-m" | "--max-hops" => o.max_hops = number(args.next(), &arg, 1, 64)? as u8,
            "-a" | "--attempts" => o.attempts = number(args.next(), &arg, 1, 10)? as u8,
            "-t" | "--timeout" => {
                o.timeout = Duration::from_millis(number(args.next(), &arg, 10, 60_000)?)
            }
            _ if arg.starts_with('-') => return Err(format!("unknown option {arg}")),
            _ if o.target.is_empty() => o.target = arg,
            _ => return Err("only one host is allowed".into()),
        }
    }
    if o.target.is_empty() {
        return Err("no host given".into());
    }
    Ok(Some(o))
}

/// Without -4 or -6, IPv4 is preferred and IPv6 is the fallback.
fn resolve(target: &str, family: Family) -> Option<IpAddr> {
    let addresses: Vec<IpAddr> = (target, 0).to_socket_addrs().ok()?.map(|a| a.ip()).collect();
    let v4 = addresses.iter().copied().find(IpAddr::is_ipv4);
    let v6 = addresses.iter().copied().find(IpAddr::is_ipv6);
    match family {
        Family::V4 => v4,
        Family::V6 => v6,
        Family::Auto => v4.or(v6),
    }
}

const HOST_WIDTH: usize = 24;
const NETWORK_WIDTH: usize = 36;

/// Column widths. An IPv6 address needs up to 39 characters, an IPv4 address 15.
struct Layout {
    ip: usize,
    rtt: usize,
}

/// Shortens text that would break the column alignment.
fn fit(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        text.to_string()
    } else {
        let mut short: String = text.chars().take(width - 2).collect();
        short.push_str("..");
        short
    }
}

/// Dim green text, but plain when piped to a file or when NO_COLOR is set.
/// Whether the terminal understands colour codes (always true outside Windows).
static COLOR: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
fn enable_ansi() -> bool {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(which: u32) -> *mut c_void;
        fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: *mut c_void, mode: u32) -> i32;
    }
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;

    // SAFETY: plain console calls; every result is checked.
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut mode = 0u32;
        if handle.is_null() || handle as isize == -1 || GetConsoleMode(handle, &mut mode) == 0 {
            return false;
        }
        SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

#[cfg(not(windows))]
fn enable_ansi() -> bool {
    true
}

fn dim_green(text: &str) -> String {
    if COLOR.load(Ordering::Relaxed)
        && std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
    {
        format!("\x1b[2;32m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

fn main() -> ExitCode {
    COLOR.store(enable_ansi(), Ordering::Relaxed);
    let options = match parse_args() {
        Ok(Some(o)) => o,
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("error: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let Some(dest) = resolve(&options.target, options.family) else {
        eprintln!("error: cannot find a matching IP address for {}", options.target);
        return ExitCode::FAILURE;
    };

    let started = Instant::now();
    let (tx, rx) = mpsc::channel();
    let (max_hops, attempts, timeout) = (options.max_hops, options.attempts, options.timeout);
    // Probing runs in its own thread, so printing never distorts the timings.
    let (tcp, port) = (options.tcp, options.port);
    let worker = thread::spawn(move || {
        if tcp {
            trace::run_tcp(dest, port, max_hops, attempts, timeout, &tx)
        } else {
            trace::run(dest, max_hops, attempts, timeout, &tx)
        }
    });

    let layout = Layout {
        ip: if dest.is_ipv6() { 39 } else { 15 },
        rtt: 7 * usize::from(options.attempts) + 1,
    };
    let mut seen = explain::Seen::default();
    let mut lookups = Lookups::new(options.dns);
    let mut status = Status::default();
    let mut hops: Vec<Hop> = Vec::new();
    let mut tracing = true;
    let mut header = false;
    let mut printed = 0;
    let mut waiting_since = Instant::now();

    loop {
        if tracing {
            match rx.recv_timeout(Duration::from_millis(80)) {
                Ok(state) => hops = rx.try_iter().last().unwrap_or(state),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => tracing = false,
            }
        } else {
            thread::sleep(Duration::from_millis(20));
        }
        for ip in hops.iter().flat_map(|h| h.addresses()) {
            lookups.request(ip);
        }
        lookups.receive();

        if !header && !hops.is_empty() {
            let mode = if options.tcp { format!(" via TCP port {}", options.port) } else { String::new() };
            println!("lightrace to {} ({dest}){mode}\n", options.target);
            println!(
                "{:>3}  {:<ip$}  {:<host$}  {:<rtt$}  Network",
                "TTL",
                "IP",
                "Host",
                "RTT, ms",
                ip = layout.ip,
                host = HOST_WIDTH,
                rtt = layout.rtt
            );
            header = true;
        }

        // Print, in order, every hop that has everything it needs.
        while let Some(hop) = hops.get(printed) {
            let finished = hop.done || !tracing;
            if !finished || !hop.addresses().iter().all(|&ip| lookups.ready(ip)) {
                break;
            }
            if options.explain && tracing && explain::needs_later(&hops, printed) {
                break;
            }
            status.clear();
            print_hop(
                &hops,
                printed,
                &lookups,
                if options.explain { Some(&mut seen) } else { None },
                &layout,
            );
            printed += 1;
            waiting_since = Instant::now();
        }

        if !tracing && printed >= hops.len() {
            break;
        }
        let later_replied = hops.iter().skip(printed + 1).any(|h| h.answers().next().is_some());
        status.show(printed + 1, waiting_since.elapsed(), later_replied);
    }
    status.clear();

    match worker.join() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            eprintln!("error: {e}");
            if e.kind() == ErrorKind::PermissionDenied {
                let hint = if cfg!(windows) {
                    "run the terminal as administrator"
                } else {
                    "raw sockets need root, run with sudo"
                };
                eprintln!("hint: {hint}");
            }
            return ExitCode::FAILURE;
        }
        Err(_) => {
            eprintln!("error: the tracing thread crashed");
            return ExitCode::FAILURE;
        }
    }
    if options.explain {
        println!("\n{}", dim_green(if options.tcp { explain::INTRO_TCP } else { explain::INTRO }));
        let label = |ip: IpAddr| -> Option<String> {
            if lookup::is_local(ip) {
                Some("private network".into())
            } else {
                let name = lookups.network(ip)?;
                Some(name.split(" - ").next().unwrap_or(name).to_string())
            }
        };
        let lines = explain::summary(&hops, &label, options.tcp);
        if !lines.is_empty() {
            println!("{}", dim_green("\nWhat happened in this trace:"));
            for line in lines {
                println!("{}", dim_green(&format!("  - {line}")));
            }
        }
        let run = explain::Run {
            tcp: options.tcp,
            port: options.port,
            attempts: options.attempts,
            timeout_ms: options.timeout.as_millis() as u64,
            elapsed_secs: started.elapsed().as_secs_f64(),
            lookups: options.dns,
        };
        let steps = explain::walkthrough(&hops, &run);
        if !steps.is_empty() {
            println!("{}", dim_green("\nHow lightrace got this result:"));
            for line in steps {
                println!("{}", dim_green(&format!("  - {line}")));
            }
        }
    }
    println!("\nDone in {:.2} s", started.elapsed().as_secs_f64());
    ExitCode::SUCCESS
}

fn print_hop(
    hops: &[Hop],
    index: usize,
    lookups: &Lookups,
    seen: Option<&mut explain::Seen>,
    layout: &Layout,
) {
    let hop = &hops[index];
    let addresses = hop.addresses();
    let first = addresses.first().copied();
    let ip = first.map_or("*".to_string(), |a| a.to_string());
    let host = fit(first.and_then(|a| lookups.name(a)).unwrap_or("-"), HOST_WIDTH);
    let network = fit(first.and_then(|a| lookups.network(a)).unwrap_or("-"), NETWORK_WIDTH);
    let rtts: Vec<String> = hop
        .probes
        .iter()
        .map(|p| p.map_or("*".into(), |a| format!("{:.1}", a.rtt.as_secs_f64() * 1000.0)))
        .collect();
    let (ip_w, host_w, rtt_w) = (layout.ip, HOST_WIDTH, layout.rtt);
    println!(
        "{:>3}  {ip:<ip_w$}  {host:<host_w$}  {:<rtt_w$}  {network}",
        hop.ttl,
        rtts.join("  ")
    );
    for extra in addresses.iter().skip(1) {
        println!("     {extra}");
    }
    if let Some(seen) = seen {
        for note in explain::hop(hops, index, seen) {
            println!("{}", dim_green(&format!("     > {note}")));
        }
    }
}
