//! Sender: offers a file, sends the missing chunks over parallel pipelined streams, then
//! confirms the whole-file hash.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::Write;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use crate::bitmap::Bitmap;
use crate::fileio::read_exact_at;
use crate::hash::{hex, sha256, sha256_file};
use crate::proto::*;
use crate::tls::{self, Fingerprint, KnownHosts, Trust};
use crate::transport::Conn;

/// How many times one chunk is resent after the receiver reports a bad hash.
const MAX_ATTEMPTS: u32 = 3;

#[derive(Debug, Clone)]
pub struct SendOptions {
    /// Parallel data connections.
    pub streams: usize,
    pub chunk_size: u32,
    /// Chunks in flight per connection before waiting for an acknowledgement (1 = stop-and-wait).
    pub window: usize,
    pub trust: Trust,
    /// Shared secret, for receivers started with one.
    pub secret: Option<String>,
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
            window: 8,
            trust: Trust::KnownHosts(tls::config_dir().join("known_hosts")),
            secret: None,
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
    /// Receiver's certificate fingerprint (None for plain TCP).
    pub fingerprint: Option<Fingerprint>,
    /// True when this run trusted the receiver for the first time and saved it.
    pub first_contact: bool,
}

impl SendReport {
    /// File size divided by total time, including hashing and verification.
    pub fn mib_per_sec(&self) -> f64 {
        self.size as f64 / 1048576.0 / self.elapsed.as_secs_f64().max(1e-9)
    }
}

/// How to open connections to the receiver.
#[derive(Clone)]
struct Dialer {
    addr: SocketAddr,
    tls: Option<Arc<ClientConfig>>,
}

impl Dialer {
    fn connect(&self) -> Result<Conn> {
        let tcp = TcpStream::connect(self.addr)
            .with_context(|| format!("connecting to {}", self.addr))?;
        tcp.set_nodelay(true)?;
        Ok(match &self.tls {
            Some(cfg) => Box::new(StreamOwned::new(
                ClientConnection::new(cfg.clone(), tls::server_name())?,
                tcp,
            )),
            None => Box::new(tcp),
        })
    }
}

struct Work {
    file: File,
    token: String,
    size: u64,
    chunk_size: u32,
    window: usize,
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

    // Who do we trust? A pinned fingerprint, one remembered from an earlier run, or (first
    // contact) whatever the receiver presents, which is then remembered.
    let host_key = addr.to_string();
    let (expected, known) = match &opts.trust {
        Trust::Plain => (None, None),
        Trust::Pinned(fp) => (Some(*fp), None),
        Trust::KnownHosts(file) => {
            let k = KnownHosts::new(file);
            (k.get(&host_key), Some(k))
        }
    };
    let verifier = match opts.trust {
        Trust::Plain => None,
        _ => Some(tls::client_config(expected)?),
    };
    let control_dialer = Dialer {
        addr,
        tls: verifier.as_ref().map(|(c, _)| c.clone()),
    };

    let mut ctrl = control_dialer.connect()?;
    let offer = Ctrl::Offer {
        id,
        name,
        size,
        chunk_size: opts.chunk_size,
        secret: opts.secret.clone(),
    };
    let negotiated = (|| -> Result<Ctrl> {
        write_hello(&mut ctrl, KIND_CONTROL).map_err(tls::explain)?;
        send_ctrl(&mut ctrl, &offer)?;
        recv_ctrl(&mut ctrl)
    })();
    let (have, token) = match negotiated {
        Ok(Ctrl::Accept { have, token }) => (have, token),
        Ok(Ctrl::Reject { reason }) => bail!("receiver refused the file: {reason}"),
        Ok(other) => bail!("unexpected reply {other:?}"),
        Err(e) => {
            let seen = verifier.as_ref().and_then(|(_, v)| v.seen());
            if let (Some(want), Some(seen)) = (expected, seen) {
                if want != seen {
                    let (what, hint) = match &opts.trust {
                        Trust::KnownHosts(p) => (
                            "receiver identity changed since the last transfer!",
                            format!(
                                "If the receiver was reinstalled on purpose, remove its line from {}.",
                                p.display()
                            ),
                        ),
                        _ => (
                            "receiver fingerprint does not match!",
                            "Check the fingerprint printed by `flux serve`.".to_string(),
                        ),
                    };
                    bail!(
                        "{what}\n  expected {}\n  got      {}\n{hint}",
                        tls::format_fingerprint(&want),
                        tls::format_fingerprint(&seen)
                    );
                }
            }
            return Err(e.context(
                "handshake with the receiver failed (is TLS set up the same on both sides?)",
            ));
        }
    };
    let fingerprint = verifier.as_ref().and_then(|(_, v)| v.seen());
    let first_contact = expected.is_none() && known.is_some();
    if let (true, Some(k), Some(fp)) = (first_contact, &known, fingerprint) {
        k.add(&host_key, &fp)?;
    }
    // Data connections are pinned to exactly the certificate the control connection saw.
    let data_dialer = Dialer {
        addr,
        tls: match fingerprint {
            Some(fp) => Some(tls::client_config(Some(fp))?.0),
            None => None,
        },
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
        token,
        size,
        chunk_size: opts.chunk_size,
        window: opts.window.max(1),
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
            let (w, d) = (Arc::clone(&work), data_dialer.clone());
            thread::spawn(move || {
                let r = d.connect().and_then(|mut s| {
                    let r = stream_chunks(&mut s, &w);
                    s.close();
                    r
                });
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

    let first_err = Mutex::new(None);
    for h in workers {
        if let Err(e) = h
            .join()
            .map_err(|_| anyhow!("sender thread panicked"))
            .and_then(|r| r)
        {
            first_err.lock().unwrap().get_or_insert(e);
        }
    }
    done.store(true, Ordering::Relaxed);
    if let Some(r) = reporter {
        let _ = r.join();
    }
    if let Some(e) = first_err.into_inner().unwrap() {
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
    let reply = recv_ctrl(&mut ctrl)?;
    ctrl.close();
    match reply {
        Ctrl::Done { name, sha256 } if sha256.eq_ignore_ascii_case(&sha) => Ok(SendReport {
            remote_name: name,
            sha256: sha,
            size,
            bytes_sent: work.bytes.load(Ordering::Relaxed),
            chunks_sent: work.sent.load(Ordering::Relaxed),
            chunks_skipped: skipped,
            resent: work.resent.load(Ordering::Relaxed),
            elapsed: started.elapsed(),
            fingerprint,
            first_contact,
        }),
        Ctrl::Done { sha256, .. } => {
            bail!("receiver stored a different file (sha256 {sha256}, expected {sha})")
        }
        Ctrl::Error { reason } => bail!("receiver could not finish: {reason}"),
        other => bail!("unexpected reply {other:?}"),
    }
}

/// Sends chunks over one connection, keeping up to `window` of them unacknowledged.
/// Acks come back in send order, so a queue of in-flight indexes matches them up. A chunk the
/// receiver reports as corrupted is re-read from disk and sent again.
fn stream_chunks(s: &mut Conn, w: &Work) -> Result<()> {
    write_hello(s, KIND_DATA).map_err(tls::explain)?;
    s.write_all(w.token.as_bytes())?;
    let mut buf = vec![0u8; w.chunk_size as usize];
    let mut in_flight: VecDeque<(u64, u32)> = VecDeque::with_capacity(w.window);
    let mut retry: Vec<(u64, u32)> = Vec::new();
    let mut status = [0u8; 1];
    loop {
        // Fill the window.
        while in_flight.len() < w.window && !w.stop.load(Ordering::Relaxed) {
            let (index, attempt) = match retry.pop() {
                Some(r) => r,
                None => {
                    if let Some(max) = w.max_chunks {
                        if w.claimed.fetch_add(1, Ordering::Relaxed) >= max {
                            w.stop.store(true, Ordering::Relaxed);
                            bail!("stopped after {max} chunks (--max-chunks)");
                        }
                    }
                    match w.queue.get(w.next.fetch_add(1, Ordering::Relaxed)) {
                        Some(&i) => (i, 1),
                        None => break,
                    }
                }
            };
            let len = chunk_len(w.size, w.chunk_size, index) as usize;
            let chunk = &mut buf[..len];
            read_exact_at(&w.file, chunk, index * w.chunk_size as u64)?;
            s.write_all(
                &ChunkHeader {
                    index,
                    len: len as u32,
                    sha256: sha256(chunk),
                }
                .encode(),
            )?;
            s.write_all(chunk)?;
            s.flush()?;
            in_flight.push_back((index, attempt));
        }
        // Collect one acknowledgement (or stop when nothing is outstanding).
        let Some((index, attempt)) = in_flight.pop_front() else {
            break;
        };
        s.read_exact(&mut status).map_err(tls::explain)?;
        match status[0] {
            STATUS_OK => {
                w.bytes.fetch_add(
                    chunk_len(w.size, w.chunk_size, index) as u64,
                    Ordering::Relaxed,
                );
                w.sent.fetch_add(1, Ordering::Relaxed);
            }
            STATUS_BAD_HASH if attempt < MAX_ATTEMPTS => {
                w.resent.fetch_add(1, Ordering::Relaxed);
                retry.push((index, attempt + 1));
            }
            STATUS_BAD_HASH => bail!("chunk {index} failed its hash check {MAX_ATTEMPTS} times"),
            _ => bail!("receiver rejected chunk {index}"),
        }
    }
    if w.stop.load(Ordering::Relaxed) && w.next.load(Ordering::Relaxed) < w.queue.len() {
        return Ok(()); // another stream failed; its error is the one reported
    }
    s.write_all(&ChunkHeader::end().encode())?;
    s.flush()?;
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
