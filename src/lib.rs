//! FLUX: a high-performance file transfer engine.
//!
//! A file is split into fixed-size chunks that travel over several TCP connections at once.
//! Every chunk carries its own SHA-256, the receiver writes it straight to its offset, and the
//! whole file is hashed again before it is renamed into place. Progress is persisted after every
//! chunk, so an interrupted transfer resumes where it stopped.
//!
//! See `docs/PROTOCOL.md` for the wire format.

pub mod bench;
pub mod bitmap;
pub mod client;
pub mod fileio;
pub mod hash;
pub mod names;
pub mod proto;
pub mod server;

pub use client::{SendOptions, SendReport, send};
pub use server::Server;
