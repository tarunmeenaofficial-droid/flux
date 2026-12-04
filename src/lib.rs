//! FLUX: a high-performance file transfer engine.
//!
//! A file is split into fixed-size chunks that travel over several TCP connections at once.
//! Every chunk carries its own SHA-256, the receiver writes it straight to its offset, and the
//! whole file is hashed again before it is renamed into place. Progress is persisted after every
//! chunk, so an interrupted transfer resumes where it stopped. Connections use TLS 1.3 with the
//! receiver's certificate pinned by fingerprint.
//!
//! See `docs/PROTOCOL.md` for the wire format.

pub mod bench;
pub mod bitmap;
pub mod client;
pub mod fileio;
pub mod hash;
pub mod link;
pub mod names;
pub mod proto;
pub mod server;
pub mod tls;
pub mod transport;

pub use client::{SendOptions, SendReport, send};
pub use server::Server;
pub use tls::{Identity, Trust};
