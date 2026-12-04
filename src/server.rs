//! Receiver: accepts control and data connections, writes chunks in place, verifies, finalizes.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use crate::bitmap::Bitmap;
use crate::fileio::write_all_at;
use crate::hash::{hex, sha256, sha256_file};
use crate::names::{sanitize, unique_path};
use crate::proto::*;

/// Progress is written to disk at most this often (and always when the last chunk arrives).
const SAVE_EVERY: Duration = Duration::from_millis(200);
/// Folder inside the receive folder that holds partial files and their resume state.
pub const WORK_DIR: &str = ".flux";

pub struct Server {
    listener: TcpListener,
    shared: Arc<Shared>,
}

struct Shared {
    dir: PathBuf,
    work: PathBuf,
    verbose: bool,
    transfers: Mutex<HashMap<String, Arc<Transfer>>>,
}

struct Transfer {
    id: String,
    name: String,
    size: u64,
    chunk_size: u32,
    chunks: u64,
    file: File,
    part: PathBuf,
    state_path: PathBuf,
    progress: Mutex<Progress>,
}

struct Progress {
    done: Bitmap,
    last_save: Instant,
}

#[derive(Serialize, Deserialize)]
struct SavedState {
    name: String,
    size: u64,
    chunk_size: u32,
    done: Bitmap,
}

impl Server {
    /// Binds the listener and prepares `dir` (created if missing) to receive files.
    pub fn bind(addr: impl ToSocketAddrs, dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        let work = dir.join(WORK_DIR);
        fs::create_dir_all(&work).with_context(|| format!("creating {}", work.display()))?;
        let listener = TcpListener::bind(addr).context("binding listener")?;
        let shared = Arc::new(Shared {
            dir,
            work,
            verbose: false,
            transfers: Mutex::new(HashMap::new()),
        });
        Ok(Self { listener, shared })
    }

    /// Print one line per finished or failed transfer.
    pub fn verbose(mut self, on: bool) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("not running yet")
            .verbose = on;
        self
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.listener
            .local_addr()
            .expect("bound listener has an address")
    }

    /// Serves forever, one thread per connection.
    pub fn run(self) -> Result<()> {
        for conn in self.listener.incoming() {
            let Ok(stream) = conn else { continue };
            let shared = Arc::clone(&self.shared);
            thread::spawn(move || {
                let peer = stream.peer_addr().ok();
                if let Err(e) = handle(stream, &shared) {
                    if shared.verbose {
                        let dropped = e.chain().any(|c| {
                            c.downcast_ref::<std::io::Error>().is_some_and(|io| {
                                matches!(
                                    io.kind(),
                                    std::io::ErrorKind::UnexpectedEof
                                        | std::io::ErrorKind::ConnectionReset
                                )
                            })
                        });
                        let who = peer.map_or_else(|| "sender".to_string(), |p| p.to_string());
                        if dropped {
                            eprintln!(
                                "flux: {who} disconnected; received chunks are kept for resume"
                            );
                        } else {
                            eprintln!("flux: {who}: {e:#}");
                        }
                    }
                }
            });
        }
        Ok(())
    }

    /// Runs the server on a background thread and returns its address.
    pub fn spawn(self) -> SocketAddr {
        let addr = self.local_addr();
        thread::spawn(move || self.run());
        addr
    }
}

fn handle(mut stream: TcpStream, shared: &Arc<Shared>) -> Result<()> {
    stream.set_nodelay(true)?;
    match read_hello(&mut stream)? {
        KIND_CONTROL => control(stream, shared),
        KIND_DATA => data(stream, shared),
        k => bail!("unknown connection kind {k}"),
    }
}

fn control(mut s: TcpStream, shared: &Arc<Shared>) -> Result<()> {
    let started = Instant::now();
    let Ctrl::Offer {
        id,
        name,
        size,
        chunk_size,
    } = recv_ctrl(&mut s)?
    else {
        bail!("expected an offer");
    };
    let t = match open_transfer(shared, &id, &name, size, chunk_size) {
        Ok(t) => t,
        Err(e) => {
            send_ctrl(
                &mut s,
                &Ctrl::Reject {
                    reason: format!("{e:#}"),
                },
            )?;
            return Err(e);
        }
    };
    let have = t.progress.lock().unwrap().done.ranges();
    send_ctrl(&mut s, &Ctrl::Accept { have })?;

    // The sender only says Finish once every chunk was acknowledged. If it disconnects
    // instead, the partial file and its state stay on disk for a later resume.
    let Ctrl::Finish { sha256: want } = recv_ctrl(&mut s)? else {
        bail!("expected finish");
    };
    match finalize(shared, t, &want) {
        Ok((path, got)) => {
            let name = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            if shared.verbose {
                let secs = started.elapsed().as_secs_f64();
                eprintln!(
                    "flux: received {name} ({:.1} MiB) in {secs:.2}s, sha256 {got}",
                    size as f64 / 1048576.0
                );
            }
            send_ctrl(&mut s, &Ctrl::Done { name, sha256: got })
        }
        Err(e) => {
            send_ctrl(
                &mut s,
                &Ctrl::Error {
                    reason: format!("{e:#}"),
                },
            )?;
            Err(e)
        }
    }
}

fn open_transfer(
    shared: &Shared,
    id: &str,
    name: &str,
    size: u64,
    chunk_size: u32,
) -> Result<Arc<Transfer>> {
    if id.len() != ID_LEN || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("bad transfer id");
    }
    let name = sanitize(name)?;
    if !(MIN_CHUNK..=MAX_CHUNK).contains(&chunk_size) {
        bail!("chunk size {chunk_size} outside {MIN_CHUNK}..={MAX_CHUNK}");
    }
    let mut map = shared.transfers.lock().unwrap();
    if let Some(t) = map.get(id) {
        if t.name == name && t.size == size && t.chunk_size == chunk_size {
            return Ok(Arc::clone(t));
        }
        bail!("transfer id already in use with different parameters");
    }

    let part = shared.work.join(format!("{id}.part"));
    let state_path = shared.work.join(format!("{id}.json"));
    let chunks = chunk_count(size, chunk_size);
    let saved = fs::read(&state_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<SavedState>(&b).ok())
        .filter(|s| {
            s.name == name && s.size == size && s.chunk_size == chunk_size && s.done.len() == chunks
        })
        .filter(|_| {
            fs::metadata(&part)
                .map(|m| m.len() == size)
                .unwrap_or(false)
        });
    let (file, done) = match saved {
        Some(s) => (
            OpenOptions::new().read(true).write(true).open(&part)?,
            s.done,
        ),
        None => {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&part)?;
            f.set_len(size)
                .context("allocating the file (disk full?)")?;
            (f, Bitmap::new(chunks))
        }
    };
    let t = Arc::new(Transfer {
        id: id.to_string(),
        name,
        size,
        chunk_size,
        chunks,
        file,
        part,
        state_path,
        progress: Mutex::new(Progress {
            done,
            last_save: Instant::now(),
        }),
    });
    t.save(&t.progress.lock().unwrap().done)?;
    map.insert(id.to_string(), Arc::clone(&t));
    Ok(t)
}

impl Transfer {
    fn save(&self, done: &Bitmap) -> Result<()> {
        let state = SavedState {
            name: self.name.clone(),
            size: self.size,
            chunk_size: self.chunk_size,
            done: done.clone(),
        };
        let tmp = self.state_path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_vec(&state)?)?;
        fs::rename(&tmp, &self.state_path)?;
        Ok(())
    }
}

fn finalize(shared: &Shared, t: Arc<Transfer>, want: &str) -> Result<(PathBuf, String)> {
    {
        let p = t.progress.lock().unwrap();
        if !p.done.is_complete() {
            bail!(
                "{} of {} chunks still missing",
                p.done.len() - p.done.count(),
                p.done.len()
            );
        }
    }
    t.file.sync_all()?;
    let got = hex(&sha256_file(&t.part)?);

    let mut map = shared.transfers.lock().unwrap();
    map.remove(&t.id);
    // Data connections drop their handle right after their last chunk; wait for that so the
    // file is closed before it is renamed (required on Windows).
    let deadline = Instant::now() + Duration::from_secs(5);
    while Arc::strong_count(&t) > 1 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    let Transfer {
        part,
        state_path,
        name,
        ..
    } = Arc::try_unwrap(t).map_err(|_| anyhow!("transfer still in use"))?;

    if !got.eq_ignore_ascii_case(want) {
        let _ = fs::remove_file(&part);
        let _ = fs::remove_file(&state_path);
        bail!("whole-file SHA-256 mismatch: sender {want}, received {got}; partial file discarded");
    }
    let dest = unique_path(&shared.dir, &name);
    fs::rename(&part, &dest).with_context(|| format!("moving into place as {}", dest.display()))?;
    let _ = fs::remove_file(&state_path);
    drop(map);
    Ok((dest, got))
}

fn data(mut s: TcpStream, shared: &Arc<Shared>) -> Result<()> {
    let mut id = [0u8; ID_LEN];
    s.read_exact(&mut id)?;
    let id = String::from_utf8_lossy(&id).into_owned();
    let Some(t) = shared.transfers.lock().unwrap().get(&id).cloned() else {
        s.write_all(&[STATUS_REJECTED])?;
        bail!("data for unknown transfer {id}");
    };
    let result = receive_chunks(&mut s, &t);
    // However the stream ended (done, dropped, refused), persist progress for a resume.
    let p = t.progress.lock().unwrap();
    let saved = t.save(&p.done);
    result.and(saved)
}

fn receive_chunks(s: &mut TcpStream, t: &Transfer) -> Result<()> {
    let mut buf = Vec::new();
    let mut hdr = [0u8; ChunkHeader::SIZE];
    loop {
        s.read_exact(&mut hdr)?;
        let h = ChunkHeader::decode(&hdr);
        if h.index == END_OF_STREAM {
            return Ok(());
        }
        if h.index >= t.chunks || h.len != chunk_len(t.size, t.chunk_size, h.index) {
            s.write_all(&[STATUS_REJECTED])?;
            bail!(
                "chunk {} with length {} does not fit the transfer",
                h.index,
                h.len
            );
        }
        buf.resize(h.len as usize, 0);
        s.read_exact(&mut buf)?;
        if sha256(&buf) != h.sha256 {
            s.write_all(&[STATUS_BAD_HASH])?;
            continue;
        }
        write_all_at(&t.file, &buf, h.index * t.chunk_size as u64)?;
        {
            let mut p = t.progress.lock().unwrap();
            p.done.set(h.index);
            if p.done.is_complete() || p.last_save.elapsed() >= SAVE_EVERY {
                t.save(&p.done)?;
                p.last_save = Instant::now();
            }
        }
        s.write_all(&[STATUS_OK])?;
    }
}

/// Removes partial transfers older than `age` from a receive folder.
pub fn clean(dir: &Path, age: Duration) -> Result<usize> {
    let mut n = 0;
    let Ok(entries) = fs::read_dir(dir.join(WORK_DIR)) else {
        return Ok(0);
    };
    for e in entries.flatten() {
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .map(|t| t.elapsed().unwrap_or_default() >= age);
        if old.unwrap_or(false) && fs::remove_file(e.path()).is_ok() {
            n += 1;
        }
    }
    Ok(n)
}
