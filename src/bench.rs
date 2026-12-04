//! Benchmarks, in two parts:
//! * **Loopback**: the network is free, so this measures FLUX's CPU cost (hashing, TLS)
//!   against a plain single-stream TCP copy.
//! * **Emulated link**: through [`crate::link`], with real round-trip delay and a per-flow
//!   throughput cap, which is where pipelining and parallel streams pay off.

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Instant, SystemTime};

use anyhow::Result;

use crate::client::{SendOptions, send};
use crate::link::{self, LinkSpec};
use crate::server::Server;
use crate::tls::{Identity, Trust};

pub struct BenchOptions {
    pub size: u64,
    pub link_size: u64,
    pub streams: Vec<usize>,
    pub chunk_size: u32,
    pub link: Option<LinkSpec>,
}

pub struct BenchRow {
    pub section: String,
    pub label: String,
    pub secs: f64,
    pub mib_per_sec: f64,
    pub baseline: bool,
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
    let identity = Identity::generate()?;
    let server = Server::bind("127.0.0.1:0", &recv)?
        .tls(&identity, true)?
        .spawn();
    let tls = Trust::Pinned(identity.fingerprint());
    let mut rows = Vec::new();

    let src = root.join("payload.bin");
    eprintln!("flux bench: writing {} MiB of test data…", opts.size >> 20);
    write_random(&src, opts.size)?;
    let section = format!("Loopback, {} MiB (CPU cost)", opts.size >> 20);
    let secs = raw_tcp_copy(&src, &root.join("raw.bin"), None)?;
    rows.push(row(
        &section,
        "raw TCP copy, no hashing",
        opts.size,
        secs,
        true,
    ));
    let max = *opts.streams.iter().max().unwrap_or(&4);
    for (label, streams, trust) in [
        ("FLUX plain TCP, 1 stream".to_string(), 1, Trust::Plain),
        ("FLUX TLS 1.3, 1 stream".to_string(), 1, tls.clone()),
        (format!("FLUX TLS 1.3, {max} streams"), max, tls.clone()),
    ] {
        let o = SendOptions {
            streams,
            chunk_size: opts.chunk_size,
            trust,
            ..Default::default()
        };
        rows.push(row(
            &section,
            &label,
            opts.size,
            flux_run(&src, server, &o, &recv)?,
            false,
        ));
    }

    if let Some(spec) = opts.link {
        let src = root.join("link.bin");
        write_random(&src, opts.link_size)?;
        let via = link::spawn(server, spec)?;
        let section = format!(
            "Emulated link: {} ms RTT, {:.0} MiB/s per connection, {} MiB",
            spec.rtt.as_millis(),
            spec.rate / 1048576.0,
            opts.link_size >> 20
        );
        eprintln!("flux bench: {section}…");
        let secs = raw_tcp_copy(&src, &root.join("raw-link.bin"), Some(spec))?;
        rows.push(row(
            &section,
            "raw TCP copy, 1 connection",
            opts.link_size,
            secs,
            true,
        ));
        let mut cases = vec![("FLUX, 1 stream, stop-and-wait".to_string(), 1, 1)];
        cases.extend(opts.streams.iter().map(|&n| {
            (
                format!(
                    "FLUX, {n} stream{}, pipelined",
                    if n == 1 { "" } else { "s" }
                ),
                n,
                8,
            )
        }));
        for (label, streams, window) in cases {
            let o = SendOptions {
                streams,
                window,
                chunk_size: opts.chunk_size,
                trust: tls.clone(),
                ..Default::default()
            };
            rows.push(row(
                &section,
                &label,
                opts.link_size,
                flux_run(&src, via, &o, &recv)?,
                false,
            ));
        }
    }
    Ok(rows)
}

fn row(section: &str, label: &str, size: u64, secs: f64, baseline: bool) -> BenchRow {
    BenchRow {
        section: section.into(),
        label: label.into(),
        secs,
        mib_per_sec: size as f64 / 1048576.0 / secs,
        baseline,
    }
}

fn flux_run(src: &Path, to: SocketAddr, o: &SendOptions, recv: &Path) -> Result<f64> {
    eprintln!(
        "flux bench:   {} stream(s), window {}…",
        o.streams, o.window
    );
    let r = send(src, to, o)?;
    fs::remove_file(recv.join(&r.remote_name))?;
    // A fresh mtime gives the next run a new transfer id, so nothing is "resumed".
    File::options()
        .append(true)
        .open(src)?
        .set_modified(SystemTime::now())?;
    Ok(r.elapsed.as_secs_f64())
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

fn raw_tcp_copy(src: &Path, dst: &Path, via: Option<LinkSpec>) -> Result<f64> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut addr = listener.local_addr()?;
    if let Some(spec) = via {
        addr = link::spawn(addr, spec)?;
    }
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
    s.shutdown(std::net::Shutdown::Write)?;
    rx.join()
        .map_err(|_| anyhow::anyhow!("receiver panicked"))??;
    Ok(t.elapsed().as_secs_f64())
}

/// Markdown tables of the results, one per section.
pub fn table(rows: &[BenchRow]) -> String {
    let mut s = String::new();
    let mut section = "";
    for r in rows {
        if r.section != section {
            section = &r.section;
            s += &format!("\n**{section}**\n\n| Mode | Time | Throughput |\n|---|---:|---:|\n");
        }
        s += &format!(
            "| {} | {:.2} s | {:.0} MiB/s |\n",
            r.label, r.secs, r.mib_per_sec
        );
    }
    s
}

/// A self-contained SVG bar chart (one scale per section), for the README.
pub fn svg(rows: &[BenchRow], caption: &str) -> String {
    const W: f64 = 860.0;
    const LABEL: f64 = 290.0;
    const BAR_MAX: f64 = W - LABEL - 110.0;
    const ROW: f64 = 30.0;
    let esc = |t: &str| {
        t.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let mut body = String::new();
    let mut y = 62.0;
    let mut sections: Vec<&str> = rows.iter().map(|r| r.section.as_str()).collect();
    sections.dedup();
    for sec in sections {
        let group: Vec<&BenchRow> = rows.iter().filter(|r| r.section == sec).collect();
        let top = group.iter().map(|r| r.mib_per_sec).fold(1.0, f64::max);
        body += &format!(r#"<text x="20" y="{y}" class="h">{}</text>"#, esc(sec));
        y += 14.0;
        for r in group {
            let w = (r.mib_per_sec / top * BAR_MAX).max(2.0);
            let fill = if r.baseline { "#9aa0a6" } else { "#ff4a1c" };
            body += &format!(
                r#"<text x="{lx}" y="{ty}" class="l" text-anchor="end">{label}</text><rect x="{bx}" y="{by}" width="{w:.1}" height="18" rx="3" fill="{fill}"/><text x="{vx:.1}" y="{ty}" class="v">{val:.0} MiB/s</text>"#,
                lx = LABEL - 10.0,
                ty = y + 13.0,
                label = esc(&r.label),
                bx = LABEL,
                by = y,
                vx = LABEL + w + 8.0,
                val = r.mib_per_sec
            );
            y += ROW;
        }
        y += 26.0;
    }
    let h = y + 6.0;
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {h}" width="{W}" height="{h}" font-family="Segoe UI, Helvetica, Arial, sans-serif">
<style>.t{{font-size:17px;font-weight:700;fill:#111}}.h{{font-size:14px;font-weight:700;fill:#111}}.l{{font-size:13px;fill:#333}}.v{{font-size:13px;font-weight:600;fill:#111}}.c{{font-size:12px;fill:#666}}</style>
<rect width="100%" height="100%" rx="10" fill="#fff"/>
<text x="20" y="30" class="t">FLUX throughput (higher is better; grey = plain TCP baseline)</text>
{body}<text x="20" y="{cy}" class="c">{caption}</text>
</svg>
"##,
        cy = h - 10.0,
        caption = esc(caption)
    )
}
