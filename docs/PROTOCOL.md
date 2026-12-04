# FLUX wire protocol (version 2)

All integers are little-endian. One transfer uses **one control connection** and **N data connections**
to the same receiver port. Every connection may run inside **TLS 1.3**; the receiver tells the two apart by
the first byte (`0x16` starts a TLS handshake, `F` starts a plain FLUX hello). A TLS-only receiver refuses
plain connections.

## Trust

The receiver has a long-lived self-signed certificate. The sender accepts it only if its SHA-256
fingerprint matches:

* an explicit `--fingerprint`, or
* the entry for `host:port` in `~/.flux/known_hosts`. On first contact the fingerprint is learned and
  saved, as SSH does with host keys; later a different fingerprint is a hard error.

Data connections are pinned to exactly the certificate the control connection saw.

## Hello (every connection, inside TLS if used)

| Bytes | Field |
|---|---|
| 4 | magic `FLUX` |
| 2 | protocol version (`2`) |
| 1 | kind: `0` control, `1` data |

A wrong magic or version closes the connection.

## Control connection

Messages are a `u32` length followed by that many bytes of JSON (max 4 MiB).

```
sender                                           receiver
  │── Offer {id, name, size, chunk_size, secret?} ─►│  check secret, name, chunk size;
  │                                                  │  allocate .flux/<id>.part
  │◄──────────── Accept {have, token} ──────────────│  have = chunk ranges stored [start, end)
  │                                                  │  token = 128 random bits, hex
  │   (data connections send the missing chunks)     │
  │── Finish {sha256} ──────────────────────────────►│  all chunks present? hash file, compare
  │◄──────────── Done {name, sha256} ───────────────│  renamed into place (or Error {reason})
```

* **id** = first 32 hex characters of `SHA-256(name ‖ size ‖ mtime ‖ chunk_size)`. Sending the same file
  again with the same settings gives the same id, which is what makes resume automatic.
* **token** is valid only while this control connection is open.
* **Reject** replaces Accept for a wrong secret, an unsafe name, a bad id or chunk size, or a plain
  connection to a TLS-only receiver.

## Data connection

After the hello, the sender writes the 32-character session token, then chunks:

| Bytes | Field |
|---|---|
| 8 | chunk index |
| 4 | payload length (must equal the expected length of that chunk) |
| 32 | SHA-256 of the payload |
| n | payload |

The sender may have several chunks in flight (default 8). The receiver processes them in order and answers
each with one status byte, so acks arrive in send order:

| Status | Meaning | Sender does |
|---|---|---|
| `0` OK | hash matched, written at `index × chunk_size` | count it |
| `1` BAD_HASH | corrupted, nothing written | re-read from disk and resend (3 attempts) |
| `2` REJECTED | unknown token, index out of range or wrong length | abort |

Index `u64::MAX` ends the stream. Chunks may arrive in any order on any connection; a repeated chunk is
harmless.

## On disk (receiver)

```
<receive folder>/
  .flux/<id>.part    the file, preallocated to its full size, filled in place
  .flux/<id>.json    {name, size, chunk_size, done-bitmap}
~/.flux/identity.der, identity.key   the receiver's certificate and private key (key is mode 0600)
```

The bitmap is saved at most every 200 ms, whenever a data connection ends, and when the last chunk
arrives. A restarted receiver reloads it. After the whole-file hash matches, the `.part` file is renamed to
the real name (`name (1).ext` if taken) and the state file is deleted. On a mismatch both are deleted.

## Limits

* File name: one plain name; no `/`, `\`, `..`, control characters, Windows-forbidden characters or device
  names (`CON`, `COM1`, …).
* Chunk size 64 KiB – 64 MiB (default 4 MiB). Control messages ≤ 4 MiB. 15 s to send the first bytes.
