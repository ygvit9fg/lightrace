mod asn;
mod explain;
// On Windows the system builds and parses packets, so most of this module is unused.
#[cfg_attr(windows, allow(dead_code))]
mod icmp;
mod trace;

use std::collections::HashMap;
use std::io::{ErrorKind, IsTerminal};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const USAGE: &str = "lightrace - a fast traceroute that explains itself

Usage: lightrace [OPTIONS] <host>   (Linux and macOS need sudo)

Options:
  -e, --explain         explain every hop
  -m, --max-hops <N>    maximum TTL, 1-64 (default 30)
  -a, --attempts <N>    probes per hop, 1-10 (default 3)
  -t, --timeout <MS>    wait after the last probe (default 1000)
  -n, --no-dns          no name and network owner lookups
  -h, --help            show this help";

struct Options {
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

fn resolve(target: &str) -> Option<Ipv4Addr> {
    (target, 0).to_socket_addrs().ok()?.find_map(|a| match a {
        SocketAddr::V4(v4) => Some(*v4.ip()),
        SocketAddr::V6(_) => None,
    })
}

/// Reverse DNS for all addresses in parallel, giving up after one second.
fn reverse_dns(ips: Vec<Ipv4Addr>) -> HashMap<Ipv4Addr, String> {
    let (tx, rx) = mpsc::channel();
    for ip in ips {
        let tx = tx.clone();
        thread::spawn(move || {
            if let Ok(name) = dns_lookup::lookup_addr(&IpAddr::V4(ip)) {
                let _ = tx.send((ip, name));
            }
        });
    }
    drop(tx);
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut names = HashMap::new();
    while let Ok((ip, name)) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        names.insert(ip, name);
    }
    names
}

/// Dim green text, but plain when piped to a file or when NO_COLOR is set.
fn dim_green(text: &str) -> String {
    if std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() {
        format!("\x1b[2;32m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

fn main() -> ExitCode {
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
    let Some(dest) = resolve(&options.target) else {
        eprintln!("error: cannot find an IPv4 address for {}", options.target);
        return ExitCode::FAILURE;
    };

    let started = Instant::now();
    let hops = match trace::run(dest, options.max_hops, options.attempts, options.timeout) {
        Ok(hops) => hops,
        Err(e) => {
            eprintln!("error: {e}");
            if e.kind() == ErrorKind::PermissionDenied {
                eprintln!("hint: raw sockets need root, run with sudo");
            }
            return ExitCode::FAILURE;
        }
    };

    let (names, networks) = if options.dns {
        let ips: Vec<Ipv4Addr> = hops.iter().flat_map(|h| h.addresses()).collect();
        (reverse_dns(ips.clone()), asn::lookup(&ips))
    } else {
        (HashMap::new(), HashMap::new())
    };

    println!("lightrace to {} ({dest})\n", options.target);
    println!(
        "{:>3}  {:<15}  {:<24}  {:<22}  Network",
        "TTL", "IP", "Host", "RTT, ms"
    );
    for (i, hop) in hops.iter().enumerate() {
        let addresses = hop.addresses();
        let ip = addresses.first().map_or("*".to_string(), |a| a.to_string());
        let host = addresses
            .first()
            .and_then(|a| names.get(a))
            .map_or("-", String::as_str);
        let rtts: Vec<String> = hop
            .probes
            .iter()
            .map(|p| p.map_or("*".into(), |a| format!("{:.1}", a.rtt.as_secs_f64() * 1000.0)))
            .collect();
        let network = addresses
            .first()
            .and_then(|a| networks.get(a))
            .map_or("-", String::as_str);
        println!(
            "{:>3}  {ip:<15}  {host:<24}  {:<22}  {network}",
            hop.ttl,
            rtts.join("  ")
        );
        for extra in addresses.iter().skip(1) {
            println!("     {extra}");
        }
        if options.explain {
            println!("{}", dim_green(&format!("     > {}", explain::hop(&hops, i))));
        }
    }
    if options.explain {
        println!("\n{}", dim_green(explain::INTRO));
    }
    println!("\nDone in {:.2} s", started.elapsed().as_secs_f64());
    ExitCode::SUCCESS
}
