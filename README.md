# FLUX

**Fast, verified, resumable, encrypted file transfer, written in Rust.** FLUX splits a file into chunks and
sends them over several pipelined TLS 1.3 connections at once. Every chunk is checked with SHA-256 and
written straight to its place on disk, and the whole file is verified before it appears. If the network
drops, run the same command again and only the missing chunks are sent.

[![CI](https://github.com/tarunmeenaofficial-droid/flux/actions/workflows/ci.yml/badge.svg)](https://github.com/tarunmeenaofficial-droid/flux/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)
![Tests](https://img.shields.io/badge/tests-35%20passing-brightgreen)

<p align="center"><img src="docs/benchmark.svg" alt="FLUX benchmark chart: 8 pipelined streams reach 99 MiB/s on a 100 ms link where plain TCP gets 20 MiB/s" width="760"></p>

**On a long-distance link (100 ms round trip), FLUX moves data 5× faster than a plain TCP copy**, with
encryption and full verification. [How this was measured ↓](#benchmarks)

```text
receiver$ flux serve --dir ~/Downloads
flux: fingerprint 9ae3bc9d 065c54b5 83fbdd5c 1bedcda3 ecedc693 3bfc3255 f8dd3579 98ffdb8c
flux: TLS 1.3 only

sender$ flux send video.mp4 192.168.1.20
flux: first transfer to 192.168.1.20:7878; trusting fingerprint 9ae3bc9d 065c54b5 83fbdd5c …
flux: sent video.mp4 as "video.mp4": 47.7 MiB in 0.29s (167 MiB/s), sha256 cf22e7c4…0cee7e40 verified, TLS 1.3
```

## Features

| | |
|---|---|
| **Parallel, pipelined streams** | N connections pull chunks from a shared queue, and each keeps up to 8 chunks in flight, so round-trip delay and per-connection limits stop capping throughput. |
| **End-to-end integrity** | SHA-256 per chunk (a corrupted chunk is rejected and resent from disk) and for the whole file before it's renamed into place. A half-written file never shows up under its real name. |
| **Automatic resume** | The receiver persists a bitmap of stored chunks. Re-running the same `send`, even after the receiver restarts, sends only what's missing. |
| **Encrypted and pinned** | TLS 1.3 (rustls). The receiver is trusted by its certificate fingerprint, SSH-style: learned on first use and remembered, or pinned explicitly. A changed identity is a hard error. |
| **Session-bound data channels** | Each transfer gets a random 128-bit token over the encrypted control channel. Data connections without it are refused, so nobody can inject chunks into someone else's transfer. |
| **Direct placement, bounded memory** | The receiver preallocates the file and writes chunks with positional I/O (`pwrite` / `seek_write`) in any order. Memory is one chunk buffer per stream, whatever the file size. |
| **Safe by default** | The sender only proposes a plain file name: paths, `..`, control characters and Windows device names (`CON`, `COM1`…) are refused. Optional shared secret for the receiver. |
| **Cross-platform** | One binary for Linux, Windows and macOS, tested on all three in CI. Also usable as a library (`flux::send`, `flux::Server`). |

## How it works

```text
 sender                                                        receiver
 ┌─────────────────────────┐  TLS 1.3, fingerprint-pinned      ┌────────────────────────────┐
 │                         │  control: Offer ───────────────►  │ check name / secret        │
 │ queue of missing chunks │  ◄──────── Accept{have, token}    │ preallocate .flux/id.part  │
 │                         │                                   │ load resume bitmap         │
 │ stream 1..N, each:      │  data 1: token, [hdr|chunk]×8 ──► │                            │
 │  read_at → SHA-256 →    │  ◄─────────────── ok ok bad ok …  │ verify chunk SHA-256       │
 │  send, up to 8 in flight│  data 2 … data N                  │ write_at(index × size)     │
 │  resend on "bad"        │                                   │ mark bitmap, persist       │
 │                         │                                   │                            │
 │ whole-file SHA-256      │  control: Finish{sha} ──────────► │ hash file, compare,        │
 │ (background thread)     │  ◄──────── Done{name}             │ rename into place          │
 └─────────────────────────┘                                   └────────────────────────────┘
```

Wire format: [docs/PROTOCOL.md](docs/PROTOCOL.md) · Threat model: [SECURITY.md](SECURITY.md)

## Benchmarks

`flux bench` runs both parts below and can write the chart above (`--svg`). Every FLUX run verifies
SHA-256 per chunk and for the whole file and checks the result byte for byte.

Measured on a **2-vCPU cloud VM** (x86-64), 4 MiB chunks:

**Emulated long-distance link.** A built-in link emulator ([`src/link.rs`](src/link.rs)) adds 100 ms of
round-trip delay and caps each TCP connection at 20 MiB/s, which is what a single flow with a 2 MiB window
achieves over 100 ms. 256 MiB file, TLS on:

| Mode | Time | Throughput | vs. plain TCP |
|---|---:|---:|---:|
| raw TCP copy, 1 connection | 13.08 s | 20 MiB/s | 1.0× |
| FLUX, 1 stream, stop-and-wait | 20.86 s | 12 MiB/s | 0.6× |
| FLUX, 1 stream, pipelined | 13.73 s | 19 MiB/s | 1.0× |
| FLUX, 2 streams, pipelined | 7.34 s | 35 MiB/s | 1.8× |
| FLUX, 4 streams, pipelined | 4.14 s | 62 MiB/s | 3.1× |
| **FLUX, 8 streams, pipelined** | **2.60 s** | **99 MiB/s** | **5.0×** |

**Loopback (CPU cost).** The network is free here, so this shows what verification and encryption cost.
1 GiB:

| Mode | Time | Throughput |
|---|---:|---:|
| raw TCP copy, no hashing | 1.73 s | 592 MiB/s |
| FLUX plain TCP, 1 stream | 3.29 s | 311 MiB/s |
| FLUX TLS 1.3, 1 stream | 3.36 s | 305 MiB/s |
| FLUX TLS 1.3, 8 streams | 3.67 s | 279 MiB/s |

**What the numbers say**

- **Pipelining:** waiting for each 4 MiB chunk's acknowledgement wastes a full round trip per chunk
  (12 MiB/s). Keeping 8 in flight hides the delay and matches the link (19 MiB/s, 1.6× faster).
- **Parallel streams** scale almost linearly while the per-connection cap is the bottleneck: 99 MiB/s with
  8 streams, 5× a single TCP connection.
- **Encryption is nearly free:** TLS 1.3 costs ~2 % (AES-GCM with hardware acceleration).
- **Verification is the main CPU cost:** each byte is hashed four times (per chunk and per file, on both
  ends), which halves loopback throughput on 2 cores. On a real network the link, not the CPU, is the limit.
  More streams don't help on loopback because the two cores are already busy.

CI re-runs the benchmark on every push and prints it in the run summary.

## Install

Download a binary from [Releases](https://github.com/tarunmeenaofficial-droid/flux/releases), or build:

```bash
git clone https://github.com/tarunmeenaofficial-droid/flux && cd flux
cargo build --release            # binary at target/release/flux
```

## Usage

| Command | What it does |
|---|---|
| `flux serve [--dir DIR] [--bind 0.0.0.0:7878] [--secret S] [--allow-plain]` | Receive files into `DIR`; prints the receiver's fingerprint |
| `flux send FILE HOST[:PORT] [--streams 4] [--window 8] [--fingerprint FP] [--secret S]` | Send, or resume sending, a file |
| `flux bench [--svg chart.svg] [--rtt-ms 100] [--link-mib 20]` | Loopback + emulated-link benchmark |
| `flux clean [--dir DIR] [--older-than-hours 24]` | Delete abandoned partial transfers |

The secret can also come from the `FLUX_SECRET` environment variable, so it stays out of shell history.

## Testing

```bash
cargo test                                   # 35 tests
cargo clippy --all-targets -- -D warnings
```

- **14 end-to-end tests over real TCP:** edge sizes (0 B, 1 B, chunk ± 1) across stream counts and window
  sizes; resume after an interruption and **after a receiver restart**; TLS with pinning;
  **impostor receiver refused**; trust-on-first-use remembering and detecting a changed identity; plain
  sender refused by a TLS-only receiver; shared secret; and a hostile sender (path traversal, corrupted
  chunks inside a pipelined window, out-of-range chunks, data without a valid session token, wrong
  whole-file hash, finishing early).
- **6 property-based tests (proptest),** each run against hundreds of random inputs: the protocol parser
  never panics on arbitrary bytes, chunks always tile the file exactly, the resume bitmap round-trips,
  and no accepted file name can escape the receive folder.
- **15 unit tests,** including the link emulator's delay and rate cap.

CI runs everything on Linux, Windows and macOS, with `rustfmt` and `clippy -D warnings`.

## Design decisions

| Decision | Why |
|---|---|
| Threads + blocking I/O, not async | A handful of long-lived, throughput-bound connections; OS threads keep the code simple and there's no runtime to tune. |
| Pipelining with in-order acks on one thread per stream | The sender writes until its window is full, then reads one ack. TCP keeps acks in order, so a queue of in-flight indexes matches them with no extra thread, and it works unchanged over TLS. A corrupted chunk is re-read from disk instead of kept in memory. |
| Fingerprint pinning instead of a certificate authority | Peer-to-peer tools have no domain to certify. SSH-style trust-on-first-use is familiar, and an explicit `--fingerprint` gives strict pinning. |
| Random per-session token for data connections | The transfer id has to be stable for resume, which makes it guessable. The token is unguessable and dies with the control session. |
| SHA-256 rather than CRC/xxHash | Detects corruption *and* matches standard tools (`sha256sum`, `Get-FileHash`). |
| `ring` crypto backend | Builds on all three OSes with no C toolchain setup. |

## Roadmap

- [ ] BLAKE3 / tree hashing, so the whole-file hash doesn't need a second read
- [ ] QUIC transport (via `quinn`) for lossy Wi-Fi
- [ ] Adaptive window and stream count from measured RTT
- [ ] Folder transfers
- [ ] Integration into [ORION](https://github.com/tarunmeenaofficial-droid/orion) as its transfer engine

## License

MIT. Built by **[Tarun Meena](https://github.com/tarunmeenaofficial-droid)** ·
[LinkedIn](https://www.linkedin.com/in/tarun-meena-b331a0444)
