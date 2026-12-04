//! Sender: offers a file, sends the missing chunks over parallel streams, then confirms the hash.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};

use crate::bitmap::Bitmap;
use crate::fileio::read_exact_at;
use crate::hash::{hex, sha256, sha256_file};
use crate::proto::*;

/// How many times one chunk is resent after the receiver reports a bad hash.
const MAX_ATTEMPTS: u32 = 3;

#[derive(Debug, Clone)]
pub struct SendOptions {
    /// Parallel TCP data connections.
    pub streams: usize,
    pub chunk_size: u32,
    /// Print a progress line to stderr.
    pub progress: bool,
    /// Stop after this many chunks, as if the connection dropped (used to test resume).
    pub max_chunks: Option<u64>,
}

impl Default for SendOptions {
    fn default() -> Self {
        Self {
            streams: 4,
            chunk_size: DEFAULT_CHUNK,
            progress: false,
            max_chunks: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SendReport {
    /// Name the receiver stored the file under (may have a ` (1)` suffix).
    pub remote_name: String,
    pub sha256: String,
    pub size: u64,
    pub bytes_sent: u64,
    pub chunks_sent: u64,
    /// Chunks the receiver already had from an earlier, interrupted attempt.
    pub chunks_skipped: u64,
    pub resent: u64,
    pub elapsed: Duration,
}

impl SendReport {
    /// File size divided by total time, including hashing and verification.
    pub fn mib_per_sec(&self) -> f64 {
        self.size as f64 / 1048576.0 / self.elapsed.as_secs_f64().max(1e-9)
    }
}

struct Work {
    file: File,
    id: String,
    size: u64,
    chunk_size: u32,
    queue: Vec<u64>,
    next: AtomicUsize,
    claimed: AtomicU64,
    max_chunks: Option<u64>,
    bytes: AtomicU64,
    sent: AtomicU64,
    resent: AtomicU64,
    stop: AtomicBool,
}

/// Sends `path` to a FLUX receiver at `addr`, resuming if the receiver has part of it already.
pub fn send(path: &Path, addr: impl ToSocketAddrs, opts: &SendOptions) -> Result<SendReport> {
    let started = Instant::now();
    let addr: SocketAddr = addr
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| anyhow!("address did not resolve"))?;
    if !(MIN_CHUNK..=MAX_CHUNK).contains(&opts.chunk_size) {
        bail!(
            "chunk size must be between {} KiB and {} MiB",
            MIN_CHUNK / 1024,
            MAX_CHUNK >> 20
        );
    }
    let meta = fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if !meta.is_file() {
        bail!("{} is not a file", path.display());
    }
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("path has no file name"))?
        .to_string_lossy()
        .into_owned();
    let size = meta.len();
    // Same file + same settings ⇒ same id, which is what lets a later run resume.
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    let id = hex(&sha256(
        format!("{name}\0{size}\0{mtime}\0{}", opts.chunk_size).as_bytes(),
    ))[..ID_LEN]
        .to_string();

    let mut ctrl = TcpStream::connect(addr).with_context(|| format!("connecting to {addr}"))?;
    ctrl.set_nodelay(true)?;
    write_hello(&mut ctrl, KIND_CONTROL)?;
    send_ctrl(
        &mut ctrl,
        &Ctrl::Offer {
            id: id.clone(),
            name,
            size,
            chunk_size: opts.chunk_size,
        },
    )?;
    let have = match recv_ctrl(&mut ctrl)? {
        Ctrl::Accept { have } => have,
        Ctrl::Reject { reason } => bail!("receiver refused the file: {reason}"),
        other => bail!("unexpected reply {other:?}"),
    };
    let total = chunk_count(size, opts.chunk_size);
    let queue = Bitmap::from_ranges(total, &have).missing();
    let skipped = total - queue.len() as u64;

    // Whole-file hash runs alongside the transfer; the second read is served by the page cache.
    let hasher = {
        let p = path.to_path_buf();
        thread::spawn(move || sha256_file(&p))
    };

    let work = Arc::new(Work {
        file: File::open(path)?,
        id,
        size,
        chunk_size: opts.chunk_size,
        next: AtomicUsize::new(0),
        claimed: AtomicU64::new(0),
        max_chunks: opts.max_chunks,
        bytes: AtomicU64::new(0),
        sent: AtomicU64::new(0),
        resent: AtomicU64::new(0),
        stop: AtomicBool::new(false),
        queue,
    });
    let streams = opts.streams.max(1).min(work.queue.len().max(1));
    let workers: Vec<_> = (0..streams)
        .filter(|_| !work.queue.is_empty())
        .map(|_| {
            let w = Arc::clone(&work);
            thread::spawn(move || {
                let r = stream_chunks(addr, &w);
                if r.is_err() {
                    w.stop.store(true, Ordering::Relaxed);
                }
                r
            })
        })
        .collect();

    let done = Arc::new(AtomicBool::new(false));
    let reporter = opts.progress.then(|| {
        let (w, done) = (Arc::clone(&work), Arc::clone(&done));
        let base = skipped * opts.chunk_size as u64;
        thread::spawn(move || progress_loop(&w, &done, base, started))
    });

    let mut first_err = None;
    for h in workers {
        if let Err(e) = h
            .join()
            .map_err(|_| anyhow!("sender thread panicked"))
            .and_then(|r| r)
        {
            first_err.get_or_insert(e);
        }
    }
    done.store(true, Ordering::Relaxed);
    if let Some(r) = reporter {
        let _ = r.join();
    }
    if let Some(e) = first_err {
        return Err(e.context("transfer interrupted; run the same command again to resume"));
    }

    let sha = hex(&hasher
        .join()
        .map_err(|_| anyhow!("hash thread panicked"))??);
    send_ctrl(
        &mut ctrl,
        &Ctrl::Finish {
            sha256: sha.clone(),
        },
    )?;
    match recv_ctrl(&mut ctrl)? {
        Ctrl::Done { name, sha256 } if sha256.eq_ignore_ascii_case(&sha) => Ok(SendReport {
            remote_name: name,
            sha256: sha,
            size,
            bytes_sent: work.bytes.load(Ordering::Relaxed),
            chunks_sent: work.sent.load(Ordering::Relaxed),
            chunks_skipped: skipped,
            resent: work.resent.load(Ordering::Relaxed),
            elapsed: started.elapsed(),
        }),
        Ctrl::Done { sha256, .. } => {
            bail!("receiver stored a different file (sha256 {sha256}, expected {sha})")
        }
        Ctrl::Error { reason } => bail!("receiver could not finish: {reason}"),
        other => bail!("unexpected reply {other:?}"),
    }
}

fn stream_chunks(addr: SocketAddr, w: &Work) -> Result<()> {
    let mut s = TcpStream::connect(addr)?;
    s.set_nodelay(true)?;
    write_hello(&mut s, KIND_DATA)?;
    s.write_all(w.id.as_bytes())?;
    let mut buf = vec![0u8; w.chunk_size as usize];
    let mut status = [0u8; 1];
    loop {
        if w.stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        if let Some(max) = w.max_chunks {
            if w.claimed.fetch_add(1, Ordering::Relaxed) >= max {
                w.stop.store(true, Ordering::Relaxed);
                bail!("stopped after {max} chunks (--max-chunks)");
            }
        }
        let i = w.next.fetch_add(1, Ordering::Relaxed);
        let Some(&index) = w.queue.get(i) else { break };
        let len = chunk_len(w.size, w.chunk_size, index) as usize;
        let chunk = &mut buf[..len];
        read_exact_at(&w.file, chunk, index * w.chunk_size as u64)?;
        let header = ChunkHeader {
            index,
            len: len as u32,
            sha256: sha256(chunk),
        }
        .encode();
        let mut attempt = 0;
        loop {
            attempt += 1;
            s.write_all(&header)?;
            s.write_all(chunk)?;
            s.read_exact(&mut status)?;
            match status[0] {
                STATUS_OK => break,
                STATUS_BAD_HASH if attempt < MAX_ATTEMPTS => {
                    w.resent.fetch_add(1, Ordering::Relaxed);
                }
                STATUS_BAD_HASH => {
                    bail!("chunk {index} failed its hash check {MAX_ATTEMPTS} times")
                }
                _ => bail!("receiver rejected chunk {index}"),
            }
        }
        w.bytes.fetch_add(len as u64, Ordering::Relaxed);
        w.sent.fetch_add(1, Ordering::Relaxed);
    }
    s.write_all(&ChunkHeader::end().encode())?;
    s.flush()?;
    // Wait for the receiver to close its side so every chunk is surely processed.
    let _ = s.shutdown(std::net::Shutdown::Write);
    let _ = s.read(&mut status);
    Ok(())
}

fn progress_loop(w: &Work, done: &AtomicBool, base: u64, started: Instant) {
    let mut last = Instant::now();
    while !done.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(100));
        if last.elapsed() < Duration::from_millis(500) {
            continue;
        }
        last = Instant::now();
        let sent = w.bytes.load(Ordering::Relaxed);
        let have = (base + sent).min(w.size);
        let pct = if w.size == 0 {
            100.0
        } else {
            have as f64 * 100.0 / w.size as f64
        };
        let rate = sent as f64 / 1048576.0 / started.elapsed().as_secs_f64().max(1e-9);
        eprint!(
            "\r  {pct:5.1}%  {:>9.1} / {:.1} MiB  {rate:8.1} MiB/s ",
            have as f64 / 1048576.0,
            w.size as f64 / 1048576.0
        );
        let _ = std::io::stderr().flush();
    }
    eprintln!();
}
