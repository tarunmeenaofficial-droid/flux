# FLUX

**A fast, verified, resumable file transfer engine in Rust.** FLUX splits a file into chunks, sends them over
several TCP connections at once, checks every chunk with SHA-256, writes each one straight to its place on
disk, and verifies the whole file before it appears. If the network drops, run the same command again and
only the missing chunks are sent.

[![CI](https://github.com/tarunmeenaofficial-droid/flux/actions/workflows/ci.yml/badge.svg)](https://github.com/tarunmeenaofficial-droid/flux/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)

```text
$ flux serve --dir ~/Downloads                      # on the receiving machine
$ flux send movie.mov 192.168.1.20 --streams 4      # on the sending machine
   48.2%     91.9 / 190.7 MiB     331.4 MiB/s
^C                                                   # network drops…
$ flux send movie.mov 192.168.1.20                  # …same command again
flux: resumed, 20 chunks were already on the receiver
flux: sent movie.mov as "movie.mov": 190.7 MiB in 0.56s (339 MiB/s), sha256 c653d3d3…a3fcfbf verified
```

## Features

- **Parallel streams:** N TCP connections pull chunks from a shared work queue, so one slow or lossy
  connection doesn't stall the transfer.
- **End-to-end integrity:** SHA-256 per chunk (a corrupted chunk is rejected and resent) and SHA-256 of the
  whole file before it is renamed into place. A half-written file never shows up under the real name.
- **Automatic resume:** the receiver keeps a bitmap of stored chunks on disk. Re-running the same `send`,
  even after the receiver restarts, sends only what is missing.
- **Direct placement:** the receiver preallocates the file and writes chunks with positional I/O
  (`pwrite` / `seek_write`), so chunks can arrive in any order with no reassembly buffer.
- **Bounded memory:** one chunk buffer per stream (4 MiB by default), whatever the file size.
- **Safe by default:** the remote side only chooses a plain file name. Paths, `..`, control characters and
  Windows device names (`CON`, `COM1`…) are rejected. Name clashes become `name (1).ext`.
- **Cross-platform:** one static binary for Linux, Windows and macOS, tested on all three in CI.

## How it works

```text
 sender                                                     receiver
 ┌──────────────────────┐  control: Offer → Accept{have}    ┌──────────────────────────┐
 │ work queue of        │ ─────────────────────────────────►│ validate name            │
 │ missing chunk indexes│                                   │ preallocate .flux/id.part│
 │                      │  data stream 1  [hdr|chunk] → ok  │ load resume bitmap       │
 │ stream 1..N threads  │ ═════════════════════════════════►│                          │
 │  read_at → SHA-256 → │  data stream 2  [hdr|chunk] → ok  │ verify chunk SHA-256     │
 │  send → wait for ack │ ═════════════════════════════════►│ write_at(index × size)   │
 │                      │  …                                │ mark bitmap, persist     │
 │ whole-file SHA-256   │                                   │                          │
 │ (background thread)  │  control: Finish{sha} → Done      │ hash file → rename into  │
 └──────────────────────┘ ─────────────────────────────────►│ place, delete state      │
                                                            └──────────────────────────┘
```

Full wire format: [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Benchmarks

`flux bench` sends a file over loopback and compares it with a plain single-stream TCP copy that does no
hashing. Every FLUX number includes SHA-256 on both sides, per chunk and for the whole file, and a byte-exact
check of the result.

1 GiB, 4 MiB chunks, measured on a **2-vCPU cloud VM** (x86-64 with SHA-NI):

| Mode | Streams | Time | Throughput | Verified |
|---|---:|---:|---:|:---:|
| raw TCP copy (baseline, no hashing) | 1 | 2.28 s | 450 MiB/s | – |
| FLUX | 1 | 4.16 s | 246 MiB/s | ✓ |
| FLUX | 2 | 3.14 s | 326 MiB/s | ✓ |
| FLUX | 4 | 3.30 s | 310 MiB/s | ✓ |
| FLUX | 8 | 3.28 s | 312 MiB/s | ✓ |

**Reading the numbers:** on loopback the network is free, so this measures CPU cost. Each byte is hashed
four times (chunk and whole file, on both ends). Going from 1 to 2 streams gains 33 % by using the second
core; beyond that the 2-core machine is saturated. On a real network, parallel streams are what keep a
lossy or high-latency link full. The CI job re-runs this benchmark on every push and prints the result in
the run summary.

Run it yourself: `flux bench --size-mib 1024 --streams 1,2,4,8`.

## Install

Download a binary from [Releases](https://github.com/tarunmeenaofficial-droid/flux/releases), or build from source:

```bash
git clone https://github.com/tarunmeenaofficial-droid/flux && cd flux
cargo build --release            # binary at target/release/flux
```

## Usage

| Command | What it does |
|---|---|
| `flux serve [--dir DIR] [--bind 0.0.0.0:7878]` | Receive files into `DIR` |
| `flux send FILE HOST[:PORT] [--streams 4] [--chunk-mib 4]` | Send (or resume sending) a file |
| `flux bench [--size-mib 512] [--streams 1,2,4,8]` | Loopback throughput benchmark |
| `flux clean [--dir DIR] [--older-than-hours 24]` | Delete abandoned partial transfers |

FLUX is also a library (`flux::send`, `flux::Server`) for embedding in other apps.

## Testing

```bash
cargo test                                   # 19 tests: unit + end-to-end over real TCP
cargo clippy --all-targets -- -D warnings
```

The end-to-end tests cover: edge sizes (0 bytes, 1 byte, chunk ± 1) with 1, 4 and 8 streams; an interrupted
transfer resuming without resending; **resume after the receiver restarts**; name collisions; and a hostile
sender (path traversal, corrupted chunk hashes, out-of-range chunks, unknown transfer ids, a wrong
whole-file hash, finishing early). CI runs everything on Linux, Windows and macOS.

## Design decisions

| Decision | Why |
|---|---|
| Threads + blocking I/O instead of async | A handful of long-lived, throughput-bound connections; OS threads keep the code simple and there's no runtime to tune. |
| Stop-and-wait ack per chunk, parallelism across streams | Simple flow control and exact resume accounting; with 4 MiB chunks the per-chunk round trip is a small share of the time. |
| SHA-256 (not CRC/xxHash) | Detects corruption *and* lets the result be checked with standard tools (`sha256sum`, `Get-FileHash`). |
| Resume id from name + size + mtime + chunk size | Re-running the same command resumes with no extra flags; a changed file gets a new id and starts clean. |
| Custom binary framing for chunks, JSON for control | Chunk headers are fixed 44 bytes on the hot path; control messages are rare, so readability wins. |

## Roadmap

- [ ] TLS with certificate pinning (today: run on a trusted network or inside Tailscale/WireGuard)
- [ ] BLAKE3 / tree hashing so the whole-file hash doesn't need a second read
- [ ] QUIC transport (via `quinn`) for lossy Wi-Fi
- [ ] Pipelined acks (window > 1) for high-latency links
- [ ] Folder transfers
- [ ] Integration into [ORION](https://github.com/tarunmeenaofficial-droid/orion) as its transfer engine

## License

MIT. Built by **[Tarun Meena](https://github.com/tarunmeenaofficial-droid)** ·
[LinkedIn](https://www.linkedin.com/in/tarun-meena-b331a0444)
