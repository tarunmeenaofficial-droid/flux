use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use flux::bench::{self, BenchOptions};
use flux::link::LinkSpec;
use flux::tls::{self, Identity, Trust};
use flux::{SendOptions, Server, send};

const DEFAULT_PORT: u16 = 7878;

#[derive(Parser)]
#[command(
    name = "flux",
    version,
    about = "Fast, verified, resumable, encrypted file transfer over parallel streams"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Receive files into a folder.
    Serve {
        /// Folder to save received files in.
        #[arg(short, long, default_value = ".")]
        dir: PathBuf,
        /// Address to listen on.
        #[arg(short, long, default_value_t = format!("0.0.0.0:{DEFAULT_PORT}"))]
        bind: String,
        /// Also accept unencrypted connections (trusted networks only).
        #[arg(long)]
        allow_plain: bool,
        /// Only accept senders that know this secret.
        #[arg(long, env = "FLUX_SECRET", hide_env_values = true)]
        secret: Option<String>,
        /// Folder holding the receiver's TLS identity [default: ~/.flux]
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Send a file. Run the same command again after an interruption to resume.
    Send {
        file: PathBuf,
        /// Receiver as HOST or HOST:PORT.
        to: String,
        /// Parallel connections.
        #[arg(short, long, default_value_t = 4)]
        streams: usize,
        /// Chunks in flight per connection (1 = stop-and-wait).
        #[arg(short, long, default_value_t = 8)]
        window: usize,
        /// Chunk size in MiB.
        #[arg(long, default_value_t = 4)]
        chunk_mib: u32,
        /// Trust only this receiver fingerprint (as printed by `flux serve`).
        #[arg(long, conflicts_with = "plain")]
        fingerprint: Option<String>,
        /// Send without encryption (receiver must run with --allow-plain).
        #[arg(long)]
        plain: bool,
        /// Secret the receiver was started with.
        #[arg(long, env = "FLUX_SECRET", hide_env_values = true)]
        secret: Option<String>,
        /// Stop after N chunks, as if the network dropped (for testing resume).
        #[arg(long, hide = true)]
        max_chunks: Option<u64>,
    },
    /// Measure throughput on loopback and over an emulated long-distance link.
    Bench {
        /// Loopback test size in MiB.
        #[arg(long, default_value_t = 1024)]
        size_mib: u64,
        /// Emulated-link test size in MiB.
        #[arg(long, default_value_t = 256)]
        link_size_mib: u64,
        /// Emulated round-trip time in ms.
        #[arg(long, default_value_t = 100)]
        rtt_ms: u64,
        /// Emulated per-connection throughput cap in MiB/s.
        #[arg(long, default_value_t = 20.0)]
        link_mib: f64,
        /// Skip the emulated-link part.
        #[arg(long)]
        no_link: bool,
        /// Stream counts to try on the link.
        #[arg(long, value_delimiter = ',', default_value = "1,2,4,8")]
        streams: Vec<usize>,
        #[arg(long, default_value_t = 4)]
        chunk_mib: u32,
        /// Also write an SVG chart here.
        #[arg(long)]
        svg: Option<PathBuf>,
    },
    /// Delete partial transfers older than N hours from a receive folder.
    Clean {
        #[arg(short, long, default_value = ".")]
        dir: PathBuf,
        #[arg(long, default_value_t = 24)]
        older_than_hours: u64,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("flux: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.cmd {
        Cmd::Serve {
            dir,
            bind,
            allow_plain,
            secret,
            identity,
        } => {
            let identity = Identity::load_or_create(&identity.unwrap_or_else(tls::config_dir))?;
            let server = Server::bind(&bind, &dir)?
                .tls(&identity, allow_plain)?
                .secret(secret.clone())
                .verbose(true);
            eprintln!(
                "flux: receiving into {} on {}",
                dir.display(),
                server.local_addr()
            );
            eprintln!(
                "flux: fingerprint {}",
                tls::format_fingerprint(&identity.fingerprint())
            );
            eprintln!(
                "flux: TLS 1.3{}{}",
                if allow_plain {
                    ", plain TCP also allowed"
                } else {
                    " only"
                },
                if secret.is_some() {
                    ", secret required"
                } else {
                    ""
                }
            );
            server.run()
        }
        Cmd::Send {
            file,
            to,
            streams,
            window,
            chunk_mib,
            fingerprint,
            plain,
            secret,
            max_chunks,
        } => {
            let to = if to.contains(':') {
                to
            } else {
                format!("{to}:{DEFAULT_PORT}")
            };
            let trust = match (plain, fingerprint) {
                (true, _) => Trust::Plain,
                (_, Some(fp)) => Trust::Pinned(tls::parse_fingerprint(&fp)?),
                _ => Trust::KnownHosts(tls::config_dir().join("known_hosts")),
            };
            let opts = SendOptions {
                streams,
                window,
                chunk_size: chunk_mib.saturating_mul(1 << 20),
                trust,
                secret,
                progress: true,
                max_chunks,
            };
            let r = send(&file, to.as_str(), &opts)?;
            if let (true, Some(fp)) = (r.first_contact, r.fingerprint) {
                eprintln!(
                    "flux: first transfer to {to}; trusting fingerprint {}\n      (check it matches what `flux serve` printed; it is now saved in ~/.flux/known_hosts)",
                    tls::format_fingerprint(&fp)
                );
            }
            if r.chunks_skipped > 0 {
                eprintln!(
                    "flux: resumed, {} chunks were already on the receiver",
                    r.chunks_skipped
                );
            }
            eprintln!(
                "flux: sent {} as {:?}: {:.1} MiB in {:.2}s ({:.0} MiB/s), sha256 {} verified{}",
                file.display(),
                r.remote_name,
                r.size as f64 / 1048576.0,
                r.elapsed.as_secs_f64(),
                r.mib_per_sec(),
                r.sha256,
                if r.fingerprint.is_some() {
                    ", TLS 1.3"
                } else {
                    ", unencrypted"
                }
            );
            Ok(())
        }
        Cmd::Bench {
            size_mib,
            link_size_mib,
            rtt_ms,
            link_mib,
            no_link,
            streams,
            chunk_mib,
            svg,
        } => {
            let link = (!no_link).then(|| LinkSpec {
                rtt: Duration::from_millis(rtt_ms),
                rate: link_mib * 1048576.0,
            });
            let opts = BenchOptions {
                size: size_mib << 20,
                link_size: link_size_mib << 20,
                streams,
                chunk_size: chunk_mib << 20,
                link,
            };
            let rows = bench::run(&opts)?;
            let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
            let caption = format!(
                "{chunk_mib} MiB chunks, {cpus} CPU threads, {} {}; every FLUX run verifies SHA-256 per chunk and for the whole file",
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            println!("{caption}");
            print!("{}", bench::table(&rows));
            if let Some(path) = svg {
                std::fs::write(&path, bench::svg(&rows, &caption))?;
                eprintln!("flux bench: chart written to {}", path.display());
            }
            Ok(())
        }
        Cmd::Clean {
            dir,
            older_than_hours,
        } => {
            let n = flux::server::clean(&dir, Duration::from_secs(older_than_hours * 3600))?;
            eprintln!("flux: removed {n} partial file(s)");
            Ok(())
        }
    }
}
