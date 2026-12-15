# lightrace

A fast, beginner-friendly traceroute written in Rust. It probes all hops at once and can explain what you are seeing.

## Why

- **Fast:** probes for every TTL are sent without waiting for the previous answer.
- **Educational:** `--explain` describes each hop in plain language.

## Install

Needs [Rust](https://rustup.rs). Linux, macOS and Windows, IPv4.

```sh
git clone https://github.com/ygvit9fg/lightrace.git lightrace
cd lightrace
cargo build --release
sudo ./target/release/lightrace --explain example.com
```

Raw sockets require root, hence `sudo`.

On Windows no administrator rights are needed (the system ICMP API is used):

```powershell
cargo build --release
.\target\release\lightrace.exe --explain example.com
```

## Options

| Option | Meaning | Default |
|---|---|---|
| `-e`, `--explain` | explain every hop | off |
| `-m`, `--max-hops N` | maximum TTL | 30 |
| `-a`, `--attempts N` | probes per hop | 3 |
| `-t`, `--timeout MS` | wait after the last probe | 1000 |
| `-n`, `--no-dns` | skip reverse DNS | off |
| `-h`, `--help` | help message | off |
| `-6`, `--ipv6` | use only ipv6 | off |
| `-4`, `--ipv4` | use only ipv4 | on |

## How it works

1. Send ICMP Echo Requests with TTL = 1, 2, 3, ... a few milliseconds apart.
2. Each router where TTL reaches 0 answers with ICMP Time Exceeded.
3. The answer quotes our probe, so its sequence number tells which TTL it belongs to.
4. The destination answers with Echo Reply.

Note: virtual machines behind NAT often distort traceroute results. Use the host system or bridged networking.

## License

MIT
