# Security

## What FLUX protects against

| Threat | Protection |
|---|---|
| Someone on the network reading or changing the file | TLS 1.3 (rustls, AES-GCM / ChaCha20-Poly1305) on every connection |
| A fake receiver impersonating the real one | Certificate pinned by SHA-256 fingerprint: explicit, or learned on first use and then enforced |
| Accidental corruption (disk, memory, network) | SHA-256 per chunk, resent on mismatch; SHA-256 of the whole file before it's renamed into place |
| A sender writing outside the receive folder | Only a single plain file name is accepted; paths, `..`, device names and forbidden characters are refused, and the property tests check that no accepted name has more than one path component |
| Injecting chunks into another sender's transfer | Data connections must present a random 128-bit token issued over the encrypted control channel; it dies with that session |
| Unwanted senders | Optional shared secret (`--secret` / `FLUX_SECRET`), compared without timing leaks |
| Memory exhaustion | Control messages capped at 4 MiB, chunks at 64 MiB, one buffer per connection; a length prefix is checked before anything is allocated |
| Slow-loris connections | 15 s to complete the handshake and hello |

## Known limits

* **Trust on first use** trusts whatever answers the very first time. For strict security, compare the
  fingerprint printed by `flux serve` or pass it with `--fingerprint`.
* Without `--secret`, anyone who can reach the port and passes TLS can upload files into the folder (like
  a drop box). Use a secret, a firewall, or a private network such as Tailscale.
* Files are not encrypted at rest; partial files sit in `.flux/` until finished or cleaned.

## Reporting

Please report vulnerabilities privately through GitHub's "Report a vulnerability" (Security tab) rather
than a public issue.
