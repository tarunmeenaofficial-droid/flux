//! Wire format. All integers are little-endian.
//!
//! Every connection starts with a 7-byte hello: `"FLUX"`, protocol version (u16), kind (u8).
//! * Control connection (kind 0): length-prefixed JSON messages ([`Ctrl`]).
//! * Data connection (kind 1): the 32-character session token from `Accept`, then chunks. Each
//!   chunk is a 44-byte header (index u64, length u32, SHA-256 of the payload) followed by the
//!   payload. The receiver answers every chunk, in order, with one status byte; the sender may
//!   have several chunks in flight. Index `u64::MAX` ends the stream.
//!
//! Either connection may be wrapped in TLS 1.3 (see `tls.rs`); the receiver tells the two apart
//! by the first byte.

use std::io::{self, Read, Write};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const MAGIC: &[u8; 4] = b"FLUX";
pub const VERSION: u16 = 2;
pub const KIND_CONTROL: u8 = 0;
pub const KIND_DATA: u8 = 1;

pub const MIN_CHUNK: u32 = 64 * 1024;
pub const MAX_CHUNK: u32 = 64 * 1024 * 1024;
pub const DEFAULT_CHUNK: u32 = 4 * 1024 * 1024;
/// Largest control message accepted (resume ranges for a multi-terabyte file still fit).
pub const MAX_CTRL: u32 = 4 * 1024 * 1024;
pub const ID_LEN: usize = 32;
pub const TOKEN_LEN: usize = 32;
pub const END_OF_STREAM: u64 = u64::MAX;

pub const STATUS_OK: u8 = 0;
pub const STATUS_BAD_HASH: u8 = 1;
pub const STATUS_REJECTED: u8 = 2;

/// Control-channel messages.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Ctrl {
    /// Sender → receiver: start or resume a transfer. `secret` is checked when the receiver
    /// was started with one.
    Offer {
        id: String,
        name: String,
        size: u64,
        chunk_size: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret: Option<String>,
    },
    /// Receiver → sender: accepted. `have` lists chunk ranges `[start, end)` already stored;
    /// `token` is a random secret that data connections must present.
    Accept {
        have: Vec<(u64, u64)>,
        token: String,
    },
    Reject {
        reason: String,
    },
    /// Sender → receiver: every chunk is acknowledged; this is the whole file's SHA-256.
    Finish {
        sha256: String,
    },
    /// Receiver → sender: file verified and renamed into place.
    Done {
        name: String,
        sha256: String,
    },
    Error {
        reason: String,
    },
}

pub fn write_hello(w: &mut impl Write, kind: u8) -> io::Result<()> {
    let mut b = [0u8; 7];
    b[..4].copy_from_slice(MAGIC);
    b[4..6].copy_from_slice(&VERSION.to_le_bytes());
    b[6] = kind;
    w.write_all(&b)
}

pub fn read_hello(r: &mut impl Read) -> Result<u8> {
    let mut b = [0u8; 7];
    r.read_exact(&mut b).context("reading hello")?;
    if &b[..4] != MAGIC {
        bail!("not a FLUX peer");
    }
    let v = u16::from_le_bytes([b[4], b[5]]);
    if v != VERSION {
        bail!("unsupported protocol version {v} (this build speaks {VERSION})");
    }
    Ok(b[6])
}

pub fn send_ctrl(w: &mut impl Write, msg: &Ctrl) -> Result<()> {
    let body = serde_json::to_vec(msg)?;
    w.write_all(&(body.len() as u32).to_le_bytes())?;
    w.write_all(&body)?;
    w.flush()?;
    Ok(())
}

pub fn recv_ctrl(r: &mut impl Read) -> Result<Ctrl> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).context("connection closed")?;
    let len = u32::from_le_bytes(len);
    if len > MAX_CTRL {
        bail!("control message too large ({len} bytes)");
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body)?;
    serde_json::from_slice(&body).context("malformed control message")
}

/// Header that precedes every chunk payload on a data connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkHeader {
    pub index: u64,
    pub len: u32,
    pub sha256: [u8; 32],
}

impl ChunkHeader {
    pub const SIZE: usize = 44;

    pub fn end() -> Self {
        Self {
            index: END_OF_STREAM,
            len: 0,
            sha256: [0; 32],
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[..8].copy_from_slice(&self.index.to_le_bytes());
        b[8..12].copy_from_slice(&self.len.to_le_bytes());
        b[12..].copy_from_slice(&self.sha256);
        b
    }

    pub fn decode(b: &[u8; Self::SIZE]) -> Self {
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&b[12..]);
        Self {
            index: u64::from_le_bytes(b[..8].try_into().unwrap()),
            len: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            sha256,
        }
    }
}

/// Number of chunks a file of `size` bytes splits into.
pub fn chunk_count(size: u64, chunk_size: u32) -> u64 {
    size.div_ceil(chunk_size as u64)
}

/// Length of chunk `index` (the last chunk may be shorter).
pub fn chunk_len(size: u64, chunk_size: u32, index: u64) -> u32 {
    let start = index * chunk_size as u64;
    (size - start).min(chunk_size as u64) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let h = ChunkHeader {
            index: 7,
            len: 1234,
            sha256: [9; 32],
        };
        assert_eq!(ChunkHeader::decode(&h.encode()), h);
    }

    #[test]
    fn ctrl_roundtrip() {
        let m = Ctrl::Accept {
            have: vec![(0, 3), (5, 9)],
            token: "t".into(),
        };
        let mut buf = Vec::new();
        send_ctrl(&mut buf, &m).unwrap();
        assert_eq!(recv_ctrl(&mut buf.as_slice()).unwrap(), m);
    }

    #[test]
    fn oversized_ctrl_rejected() {
        let mut buf = (MAX_CTRL + 1).to_le_bytes().to_vec();
        buf.extend_from_slice(b"{}");
        assert!(recv_ctrl(&mut buf.as_slice()).is_err());
    }

    #[test]
    fn hello_checks_magic_and_version() {
        let mut ok = Vec::new();
        write_hello(&mut ok, KIND_DATA).unwrap();
        assert_eq!(read_hello(&mut ok.as_slice()).unwrap(), KIND_DATA);
        assert!(read_hello(&mut &b"HTTP/1."[..]).is_err());
        let mut bad = ok.clone();
        bad[4] = 99;
        assert!(read_hello(&mut bad.as_slice()).is_err());
    }

    #[test]
    fn chunk_math() {
        assert_eq!(chunk_count(0, 4), 0);
        assert_eq!(chunk_count(8, 4), 2);
        assert_eq!(chunk_count(9, 4), 3);
        assert_eq!(chunk_len(9, 4, 2), 1);
        assert_eq!(chunk_len(8, 4, 1), 4);
    }
}
