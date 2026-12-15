//! Who owns each address: the free Team Cymru whois service (plain TCP, port 43).

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(2);

/// Looks up all addresses in one request. Returns an empty map if the service is unreachable.
pub fn lookup(ips: &[IpAddr]) -> HashMap<IpAddr, String> {
    query(ips).map(|text| parse(&text)).unwrap_or_default()
}

fn query(ips: &[IpAddr]) -> io::Result<String> {
    let server = ("whois.cymru.com", 43)
        .to_socket_addrs()?
        .find(|a| a.is_ipv4())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address"))?;
    let mut stream = TcpStream::connect_timeout(&server, TIMEOUT)?;
    stream.set_read_timeout(Some(TIMEOUT))?;

    let mut request = String::from("begin\nverbose\n");
    for ip in ips {
        request.push_str(&format!("{ip}\n"));
    }
    request.push_str("end\n");
    stream.write_all(request.as_bytes())?;

    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

/// Columns: AS | IP | prefix | country | registry | allocated | AS name
fn parse(text: &str) -> HashMap<IpAddr, String> {
    text.lines()
        .filter_map(|line| {
            let columns: Vec<&str> = line.split('|').map(str::trim).collect();
            if columns.len() < 7 || columns[0] == "NA" {
                return None;
            }
            let ip = columns[1].parse().ok()?;
            Some((ip, format!("AS{} {}", columns[0], columns[6])))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_verbose_answer() {
        let text = "Bulk mode; whois.cymru.com\n\
            15169 | 8.8.8.8 | 8.8.8.0/24 | US | arin | 2023-12-28 | GOOGLE, US\n\
            NA | 10.0.0.1 | NA | | other | | NA\n";
        let map = parse(text);
        assert_eq!(map.len(), 1);
        assert_eq!(map[&IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8))], "AS15169 GOOGLE, US");
    }
}
