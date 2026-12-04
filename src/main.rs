use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use flux::bench::{self, BenchOptions};
use flux::{SendOptions, Server, send};

const DEFAULT_PORT: u16 = 7878;

#[derive(Parser)]
#[command(
    name = "flux",
    version,
    about = "Fast, verified, resumable file transfer over parallel TCP streams"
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
    },
    /// Send a file. Run the same command again after an interruption to resume.
    Send {
        file: PathBuf,
        /// Receiver as HOST or HOST:PORT.
        to: String,
        /// Parallel TCP connections.
        #[arg(short, long, default_value_t = 4)]
        streams: usize,
        /// Chunk size in MiB.
        #[arg(long, default_value_t = 4)]
        chunk_mib: u32,
        /// Stop after N chunks, as if the network dropped (for testing resume).
        #[arg(long, hide = true)]
        max_chunks: Option<u64>,
    },
    /// Measure throughput over loopback.
    Bench {
        /// Test file size in MiB.
        #[arg(long, default_value_t = 512)]
        size_mib: u64,
        /// Stream counts to try.
        #[arg(long, value_delimiter = ',', default_value = "1,2,4,8")]
        streams: Vec<usize>,
        #[arg(long, default_value_t = 4)]
        chunk_mib: u32,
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
        Cmd::Serve { dir, bind } => {
            let server = Server::bind(&bind, &dir)?.verbose(true);
            eprintln!(
                "flux: receiving into {} on {}",
                dir.display(),
                server.local_addr()
            );
            server.run()
        }
        Cmd::Send {
            file,
            to,
            streams,
            chunk_mib,
            max_chunks,
        } => {
            let to = if to.contains(':') {
                to
            } else {
                format!("{to}:{DEFAULT_PORT}")
            };
            let opts = SendOptions {
                streams,
                chunk_size: chunk_mib.saturating_mul(1 << 20),
                progress: true,
                max_chunks,
            };
            let r = send(&file, to.as_str(), &opts)?;
            if r.chunks_skipped > 0 {
                eprintln!(
                    "flux: resumed, {} chunks were already on the receiver",
                    r.chunks_skipped
                );
            }
            eprintln!(
                "flux: sent {} as {:?}: {:.1} MiB in {:.2}s ({:.0} MiB/s), sha256 {} verified",
                file.display(),
                r.remote_name,
                r.size as f64 / 1048576.0,
                r.elapsed.as_secs_f64(),
                r.mib_per_sec(),
                r.sha256
            );
            Ok(())
        }
        Cmd::Bench {
            size_mib,
            streams,
            chunk_mib,
        } => {
            let rows = bench::run(&BenchOptions {
                size: size_mib << 20,
                streams,
                chunk_size: chunk_mib << 20,
            })?;
            let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
            println!("{size_mib} MiB over loopback, {chunk_mib} MiB chunks, {cpus} CPU threads\n");
            print!("{}", bench::table(&rows));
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
