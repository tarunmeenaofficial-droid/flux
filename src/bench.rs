//! Loopback benchmark: a plain single-stream TCP copy as the baseline, then FLUX with
//! 1..N streams. FLUX numbers include per-chunk and whole-file SHA-256 on both sides.

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Instant;

use anyhow::Result;

use crate::client::{SendOptions, send};
use crate::server::Server;

pub struct BenchOptions {
    pub size: u64,
    pub streams: Vec<usize>,
    pub chunk_size: u32,
}

pub struct BenchRow {
    pub mode: String,
    pub streams: usize,
    pub secs: f64,
    pub mib_per_sec: f64,
    pub verified: bool,
}

/// Runs the benchmark in a temporary folder that is removed afterwards.
pub fn run(opts: &BenchOptions) -> Result<Vec<BenchRow>> {
    let root = std::env::temp_dir().join(format!("flux-bench-{}", std::process::id()));
    let result = run_in(&root, opts);
    let _ = fs::remove_dir_all(&root);
    result
}

fn run_in(root: &Path, opts: &BenchOptions) -> Result<Vec<BenchRow>> {
    let recv = root.join("recv");
    fs::create_dir_all(&recv)?;
    let src = root.join("payload.bin");
    eprintln!(
        "flux bench: writing {:.0} MiB of test data…",
        opts.size as f64 / 1048576.0
    );
    write_random(&src, opts.size)?;
    let mib = opts.size as f64 / 1048576.0;
    let mut rows = Vec::new();

    let secs = raw_tcp_copy(&src, &root.join("raw.bin"))?;
    rows.push(BenchRow {
        mode: "raw TCP copy (baseline, no hashing)".into(),
        streams: 1,
        secs,
        mib_per_sec: mib / secs,
        verified: false,
    });

    let addr = Server::bind("127.0.0.1:0", &recv)?.spawn();
    for &n in &opts.streams {
        let report = send(
            &src,
            addr,
            &SendOptions {
                streams: n,
                chunk_size: opts.chunk_size,
                ..Default::default()
            },
        )?;
        let secs = report.elapsed.as_secs_f64();
        rows.push(BenchRow {
            mode: "FLUX (SHA-256 per chunk + whole file)".into(),
            streams: n,
            secs,
            mib_per_sec: mib / secs,
            verified: true,
        });
        fs::remove_file(recv.join(&report.remote_name))?;
        // A fresh mtime gives the next run a new transfer id, so nothing is "resumed".
        File::options()
            .append(true)
            .open(&src)?
            .set_modified(std::time::SystemTime::now())?;
    }
    Ok(rows)
}

fn write_random(path: &Path, size: u64) -> io::Result<()> {
    let mut f = BufWriter::with_capacity(1 << 20, File::create(path)?);
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut block = vec![0u8; 1 << 20];
    let mut left = size;
    while left > 0 {
        for w in block.chunks_exact_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            w.copy_from_slice(&x.to_le_bytes());
        }
        let n = left.min(block.len() as u64) as usize;
        f.write_all(&block[..n])?;
        left -= n as u64;
    }
    f.flush()
}

fn raw_tcp_copy(src: &Path, dst: &Path) -> Result<f64> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let dst: PathBuf = dst.to_path_buf();
    let rx = thread::spawn(move || -> io::Result<()> {
        let (mut s, _) = listener.accept()?;
        let mut out = File::create(&dst)?;
        io::copy(&mut s, &mut out)?;
        out.sync_all()
    });
    let t = Instant::now();
    let mut s = TcpStream::connect(addr)?;
    io::copy(&mut File::open(src)?, &mut s)?;
    drop(s);
    rx.join()
        .map_err(|_| anyhow::anyhow!("receiver panicked"))??;
    Ok(t.elapsed().as_secs_f64())
}

/// Markdown table of the results.
pub fn table(rows: &[BenchRow]) -> String {
    let mut s = String::from(
        "| Mode | Streams | Time | Throughput | Verified |\n|---|---:|---:|---:|:---:|\n",
    );
    for r in rows {
        s += &format!(
            "| {} | {} | {:.2} s | {:.0} MiB/s | {} |\n",
            r.mode,
            r.streams,
            r.secs,
            r.mib_per_sec,
            if r.verified { "✓" } else { "–" }
        );
    }
    s
}
