# lightrace

A fast traceroute that explains itself. Written in Rust, works on Linux, macOS and Windows.

- **Fast:** probes for every hop are sent at once (5 ms apart) instead of waiting for each answer. A typical trace takes 1-2 seconds, not a minute.
- **Live:** each hop is printed as soon as its answer arrives.
- **Educational:** `-e` explains what you are seeing, in plain language.
- **Informative:** shows host names and *who owns each network* (for example `AS15169 GOOGLE`).
- **Flexible:** ICMP ping probes or real TCP connection attempts, IPv4 or IPv6.

```
$ sudo lightrace google.com
lightrace to google.com (172.253.152.101)

TTL  IP               Host                      RTT, ms                 Network
  1  192.168.100.1    -                         17.1  11.3  5.6         -
  2  100.124.0.1      -                         5.1  5.1  6.5           -
  3  172.16.248.97    -                         4.4  4.4  4.3           -
  4  84.54.64.66      -                         7.6  5.2  5.2           AS8193 BRM-AS - _Uzbektelekom_ Joi..
  5  195.69.189.250   -                         6.1  5.1  12.8          AS28910 INTAL-ASN - _Uzbektelekom_..
  6  195.69.189.33    -                         7.1  9.9  7.3           AS28910 INTAL-ASN - _Uzbektelekom_..
  7  172.253.152.101  yulpptr-in-f101.1e100...  103.1  103.7  102.2     AS15169 GOOGLE - Google LLC, US

Done in 1.49 s
```

A `*` instead of an address or time means that no answer came back in time.

## Contents

- [Platform support](#platform-support)
- [Installation](#installation)
- [Usage](#usage)
- [Options](#options)
- [Reading the output](#reading-the-output)
- [Explain mode](#explain-mode--e)
- [TCP mode](#tcp-mode--t)
- [How it works](#how-it-works)
- [Troubleshooting](#troubleshooting)
- [Privacy](#privacy)
- [Development](#development)
- [Roadmap](#roadmap)
- [License](#license)

## Platform support

| Feature | Linux | macOS | Windows |
|---|---|---|---|
| ICMP mode, IPv4 | yes | yes | yes |
| ICMP mode, IPv6 | yes | yes | yes |
| TCP mode (`-T`) | yes | yes | **not yet** (use WSL) |
| Needs `sudo` / administrator | yes (see below for a way around it) | yes | **no** |
| Coloured explanations | yes | yes | yes (Windows 10 and later) |

**Testing status, stated honestly:** the author uses lightrace daily on macOS (IPv4, IPv6 and TCP mode). On Linux, macOS and Windows the project is compiled and its unit tests are run automatically on every push (GitHub Actions). Runtime behaviour on Linux and especially on real Windows machines has had less testing. If something misbehaves, please open an issue and include the full output.

## Installation

There are no prebuilt binaries yet, so you build lightrace once from source. It takes a minute or two.

### 1. Install Rust

Use [rustup](https://rustup.rs), the official installer. Do not use your distribution's `cargo` package: it is often too old.

**Linux and macOS**

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

Press Enter to accept the defaults, then **open a new terminal** (or run `source "$HOME/.cargo/env"`). Check it:

```sh
cargo --version
```

A C linker is also required:

| System | Command |
|---|---|
| Debian, Ubuntu, Kali | `sudo apt install -y build-essential curl git` |
| Fedora | `sudo dnf install -y gcc git curl` |
| Arch | `sudo pacman -S --needed base-devel git curl` |
| macOS | `xcode-select --install` |

**Windows**

Download and run `rustup-init.exe` from <https://rustup.rs>. When it asks about the **Microsoft C++ Build Tools**, let it install them (the "Desktop development with C++" workload). Then open a **new** PowerShell window and check:

```powershell
cargo --version
```

### 2. Get the source code

With Git:

```sh
git clone https://github.com/ygvit9fg/lightrace.git
cd lightrace
```

This repository uses the SHA-256 object format. Very old versions of Git cannot clone it. If `git clone` fails, use **Code → Download ZIP** on the GitHub page, unpack the archive and open a terminal in the unpacked folder.

### 3. Build

```sh
cargo build --release
```

The program is created at `target/release/lightrace` (on Windows: `target\release\lightrace.exe`).

### 4. Install (optional, but recommended)

So you can type just `lightrace` from anywhere.

**Linux and macOS**

```sh
sudo mkdir -p /usr/local/bin
sudo install -m 755 target/release/lightrace /usr/local/bin/lightrace
```

Use `/usr/local/bin` rather than `cargo install`: `sudo` usually does not search `~/.cargo/bin`, so `sudo lightrace` would not find the program there. Repeat the `install` command after every rebuild.

**Windows**

```powershell
cargo install --path .
```

This puts `lightrace.exe` into `%USERPROFILE%\.cargo\bin`, which rustup already added to your `PATH`. Open a new PowerShell window afterwards.

### Linux only: running without `sudo`

Instead of `sudo`, you can give the program one specific permission:

```sh
sudo setcap cap_net_raw+ep /usr/local/bin/lightrace
```

After that, `lightrace google.com` works as a normal user. Repeat the command after each reinstall, because replacing the file removes the permission. This does not work on macOS.

## Usage

```sh
lightrace [OPTIONS] <host>
```

`<host>` is a domain name or an IP address. Linux and macOS need `sudo` in front (unless you used `setcap`). Windows does not.

| System | Example |
|---|---|
| Linux, macOS | `sudo lightrace -e google.com` |
| Windows (PowerShell) | `lightrace -e google.com` |
| Not installed yet, Linux/macOS | `sudo ./target/release/lightrace -e google.com` |
| Not installed yet, Windows | `.\target\release\lightrace.exe -e google.com` |

More examples:

```sh
sudo lightrace google.com               # plain trace
sudo lightrace -e google.com            # with explanations
sudo lightrace -6 google.com            # force IPv6
sudo lightrace -T google.com            # TCP probes to port 443
sudo lightrace -T -p 80 -e google.com   # TCP probes to port 80, with explanations
sudo lightrace -a 5 -m 20 -t 2000 example.com
sudo lightrace -n 1.1.1.1               # no name and owner lookups
```

## Options

| Option | Meaning | Default |
|---|---|---|
| `-e`, `--explain` | explain the trace in plain language | off |
| `-T`, `--tcp` | probe with TCP connection attempts (Linux and macOS) | off (ICMP ping) |
| `-p`, `--port N` | TCP port to connect to, 1-65535 | 443 |
| `-4`, `--ipv4` | use IPv4 only | |
| `-6`, `--ipv6` | use IPv6 only | |
| `-m`, `--max-hops N` | highest TTL to try, 1-64 | 30 |
| `-a`, `--attempts N` | probes per hop, 1-10 | 3 |
| `-t`, `--timeout MS` | how long to wait for an answer, 10-60000 | 1000 |
| `-n`, `--no-dns` | skip host name and network owner lookups | off |
| `-h`, `--help` | show help | |

Without `-4` or `-6`, lightrace prefers IPv4 and falls back to IPv6 if the host has no IPv4 address.

Set the environment variable `NO_COLOR` to turn colours off. Colours are never used when the output is redirected to a file.

## Reading the output

| Column | Meaning |
|---|---|
| **TTL** | hop number: how many routers away this device is |
| **IP** | address of the router that answered. `*` means no answer |
| **Host** | name from reverse DNS. `-` means the owner did not publish one (very common for routers) |
| **RTT, ms** | round-trip time of each probe: how long it took to reach the router and for the answer to come back |
| **Network** | who owns the address: autonomous system number and name. `-` for private addresses |

Things that look like problems but are not:

- **Rows with `*` in the middle of a trace.** Many routers do not answer probes, or limit how many they answer. If later hops answer, your traffic passes through normally.
- **Several addresses on one hop.** The network spreads connections over several equal routes (load balancing).
- **A big jump in RTT.** Often just a long-distance link, for example leaving a country or crossing an ocean. A delay that stays high afterwards is distance, not congestion.

## Explain mode (`-e`)

`-e` adds notes under the hops worth knowing about and a summary at the end. It stays quiet about ordinary routers.

- Notes appear only where there is something to say: your own router, private or carrier-grade NAT addresses, silent hops, load balancing, delay jumps, the destination.
- Each term (RTT, ICMP, CGNAT, load balancing, ...) is explained once, the first time it appears.
- At the end you get **what happened in this trace** and **how lightrace got this result**: how many probes were sent, how answers were matched, how the end was recognised, and how long a traditional one-probe-at-a-time traceroute would have needed for the same result.

```
What happened in this trace:
  - The destination was reached at hop 8 (about 89 ms away).
  - The TCP port is open: a real connection could be made, not just a ping.
  - Your traffic crossed: private network (hops 1-3) -> AS8193 BRM-AS (hop 4) -> AS28910 INTAL-ASN (hops 5-7) -> AS15169 GOOGLE (hop 8).
  - Biggest delay jump: +77 ms between hop 6 and hop 7. The delay stays high afterwards, so this is most likely real distance (a long or undersea link), not congestion.
```

## TCP mode (`-T`)

Many firewalls drop ping but let web traffic through. In TCP mode every probe is a real connection attempt (SYN) to a port, 443 by default, with a growing TTL. Routers answer exactly as before. The destination answers the handshake:

- **SYN-ACK:** the port is open and a server is listening.
- **RST:** the port is closed, but the machine was reached and the path works.

Both count as "destination reached". This also helps to tell apart "the destination ignores ping" from "the destination is down".

Notes:

- TCP mode works on Linux and macOS, with IPv4 and IPv6. On Windows it is not available yet.
- It still needs `sudo` (or `setcap` on Linux), because answers from routers are read through a raw ICMP socket.
- Every probe uses a different source port, and load balancers choose routes by port. Probes of one hop can therefore take different paths, and you may see extra addresses. This is normal and is explained by `-e`.

## How it works

1. lightrace sends probes with TTL 1, 2, 3, ... about 5 ms apart, without waiting for answers.
2. A router that sees the TTL reach 0 drops the packet and answers with an ICMP "time exceeded" message. That message quotes the start of our probe, so lightrace knows which probe it belongs to: by the ping's sequence number, or by the source port in TCP mode.
3. The destination answers the ping (echo reply), or the TCP handshake (SYN-ACK or RST). From then on, higher TTLs are not needed and the table ends there.
4. Hops are printed in order as soon as they are complete. A hop is complete when all of its probes were answered or timed out.
5. Host names (reverse DNS) and network owners are looked up in the background.

Platform details:

- **Linux and macOS:** raw sockets (ICMP for IPv4 and ICMPv6 for IPv6), which is why root is needed.
- **Windows:** the system ICMP API, the same one used by `tracert`. Each probe runs in its own thread. No administrator rights needed.

## Troubleshooting

| Problem | Likely cause and fix |
|---|---|
| `Operation not permitted` or `hint: raw sockets need root` | Run with `sudo` (Linux/macOS), or use `setcap` on Linux. |
| `sudo: lightrace: command not found` | The program is not in a folder that `sudo` searches. Install it into `/usr/local/bin` as shown above, or use the full path `./target/release/lightrace`. |
| `cargo: command not found` | Open a new terminal, or run `source "$HOME/.cargo/env"`. |
| `linker 'cc' not found` or `link.exe not found` | The C build tools are missing. See the installation section for your system. |
| `Network is unreachable` or `cannot find a matching IP address` with `-6` | Your network has no IPv6. Use `-4`, or run without `-4`/`-6`. |
| Only `*` everywhere | A firewall or VPN blocks ICMP. Try TCP mode: `sudo lightrace -T example.com`. |
| First hops look wrong inside a virtual machine | The VM's network address translation distorts traces. Run lightrace on the host, or use a bridged network adapter. |
| The last hop is never reached | The destination may ignore ping: try `-T`. Or raise the limit with `-m 40`. |
| `TCP mode is not supported on Windows yet` | Use the default ICMP mode, or run lightrace in WSL. |
| `git clone` fails | This repository uses the SHA-256 object format, which old Git versions do not understand. Use **Code → Download ZIP**. |
| Garbage like `[2;32m` around the explanations | Your terminal does not understand colours. Set `NO_COLOR=1`. |

## Privacy

- Host names are requested from your system's DNS resolver.
- To find network owners, lightrace sends the **public addresses of the routers on the path** (not your own address) to the free whois service of [Team Cymru](https://team-cymru.com) (`whois.cymru.com`, port 43). Private addresses (for example `192.168.x.x`, `10.x.x.x`, CGNAT `100.64.x.x`, IPv6 `fe80::` and `fc00::`) are never sent.
- Use `-n` to turn off both lookups. lightrace then makes no network requests except the probes themselves.

## Development

```sh
cargo build
cargo test
```

Source layout:

| File | Purpose |
|---|---|
| `src/main.rs` | command line, table output, background lookups |
| `src/icmp.rs` | building and parsing ICMP and ICMPv6 packets |
| `src/trace.rs` | shared types, chooses the platform backend |
| `src/unix.rs` | ICMP probing with raw sockets (Linux, macOS) |
| `src/tcp.rs` | TCP probing (Linux, macOS) |
| `src/windows.rs` | ICMP probing with the Windows API |
| `src/lookup.rs`, `src/asn.rs` | host names and network owners |
| `src/explain.rs` | the explanations and summaries |
| `src/status.rs` | the temporary "waiting for hop N" line |

The CI workflow builds and tests on Linux, macOS and Windows for every push.

## Roadmap

- [x] IPv6
- [x] TCP probes (Linux, macOS)
- [x] Windows support (ICMP)
- [ ] TCP mode on Windows
- [ ] UDP probes
- [ ] QUIC reachability check
- [ ] Automatic mode: fall back to TCP when ICMP gets no answer
- [ ] Repeated traces with statistics per hop
- [ ] JSON output
- [ ] Prebuilt binaries on the Releases page

## License

MIT, see [LICENSE](LICENSE).
