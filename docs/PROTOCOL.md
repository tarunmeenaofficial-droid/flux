# FLUX wire protocol (version 1)

All integers are little-endian. One transfer uses **one control connection** and **N data connections**
to the same receiver port.

## Hello (every connection)

| Bytes | Field |
|---|---|
| 4 | magic `FLUX` |
| 2 | protocol version (`1`) |
| 1 | kind: `0` control, `1` data |

A wrong magic or version closes the connection.

## Control connection

Messages are a `u32` length followed by that many bytes of JSON (max 4 MiB).

```
sender                                   receiver
  │── Offer {id, name, size, chunk_size} ──►│  validate name, allocate .flux/<id>.part
  │◄──────────── Accept {have} ─────────────│  have = chunk ranges already stored [start, end)
  │                                          │
  │   (data connections send missing chunks) │
  │                                          │
  │── Finish {sha256} ──────────────────────►│  all chunks present? hash the file, compare
  │◄──────────── Done {name, sha256} ───────│  renamed into place (or Error {reason})
```

* **id**: first 32 hex characters of `SHA-256(name ‖ size ‖ mtime ‖ chunk_size)`. The same file sent
  again with the same settings gets the same id, which is what makes resume automatic.
* **Reject** is sent instead of Accept for an unsafe name, a bad id or an out-of-range chunk size.

## Data connection

After the hello, the sender writes the 32-byte transfer id, then any number of chunks:

| Bytes | Field |
|---|---|
| 8 | chunk index |
| 4 | payload length (must equal the expected length of that chunk) |
| 32 | SHA-256 of the payload |
| n | payload |

The receiver answers every chunk with one status byte:

| Status | Meaning | Sender does |
|---|---|---|
| `0` OK | hash matched, written at `index × chunk_size` | next chunk |
| `1` BAD_HASH | corrupted in transit, nothing written | resend (up to 3 attempts) |
| `2` REJECTED | unknown transfer, index out of range or wrong length | abort |

Index `u64::MAX` ends the stream. Chunks may arrive in any order on any connection; a repeated chunk is
harmless.

## On disk (receiver)

```
<receive folder>/
  .flux/<id>.part    the file, preallocated to its full size, filled in place
  .flux/<id>.json    {name, size, chunk_size, done-bitmap}
```

The bitmap is saved at most every 200 ms, when a data connection ends, and when the last chunk arrives.
A restarted receiver reloads it, so a sender that reconnects only sends what is missing. After the
whole-file hash matches, the `.part` file is renamed to the real name (`name (1).ext` if taken) and the
state file is deleted. On a mismatch both are deleted.

## Limits and guarantees

* File names: a single plain name; no `/`, `\`, `..`, control characters, Windows-forbidden characters
  or device names (`CON`, `COM1`, …). Never a path.
* Chunk size: 64 KiB – 64 MiB (default 4 MiB). Control messages: 4 MiB.
* Integrity: per-chunk SHA-256 on receipt, whole-file SHA-256 before the file appears.
* Not provided in v1: encryption or authentication. Run FLUX on a trusted network or inside a VPN
  such as Tailscale/WireGuard.
