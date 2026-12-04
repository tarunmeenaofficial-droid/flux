//! A user-space network link emulator for benchmarks: a TCP proxy that adds a round-trip delay
//! and caps each connection's throughput, like a long-distance link where every TCP flow is
//! limited by its window (a 2 MiB window over 100 ms tops out near 20 MiB/s).

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Result;

#[derive(Debug, Clone, Copy)]
pub struct LinkSpec {
    /// Round-trip time added by the link.
    pub rtt: Duration,
    /// Throughput cap per connection and direction, in bytes per second.
    pub rate: f64,
}

/// Starts a proxy that forwards to `target` through the emulated link; returns its address.
pub fn spawn(target: SocketAddr, spec: LinkSpec) -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    thread::spawn(move || {
        for inbound in listener.incoming().flatten() {
            let Ok(outbound) = TcpStream::connect(target) else {
                continue;
            };
            let _ = inbound.set_nodelay(true);
            let _ = outbound.set_nodelay(true);
            if let (Ok(a), Ok(b)) = (inbound.try_clone(), outbound.try_clone()) {
                pipe(inbound, outbound, spec);
                pipe(b, a, spec);
            }
        }
    });
    Ok(addr)
}

/// Forwards `from` → `to` with half the RTT of delay and the rate cap.
fn pipe(mut from: TcpStream, to: TcpStream, spec: LinkSpec) {
    // ~4 MiB in transit per direction: enough for the bandwidth-delay product, and bounded so
    // the sender feels back-pressure like on a real link.
    let (tx, rx) = sync_channel::<(Instant, Vec<u8>)>(64);
    let delay = spec.rtt / 2;
    thread::spawn(move || {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match from.read(&mut buf) {
                Ok(0) | Err(_) => {
                    let _ = tx.send((Instant::now() + delay, Vec::new()));
                    return;
                }
                Ok(n) => {
                    if tx
                        .send((Instant::now() + delay, buf[..n].to_vec()))
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
    });
    thread::spawn(move || deliver(rx, to, spec.rate));
}

fn deliver(rx: Receiver<(Instant, Vec<u8>)>, mut to: TcpStream, rate: f64) {
    let mut free_at = Instant::now();
    for (due, data) in rx {
        if data.is_empty() {
            break;
        }
        // The bytes can't leave before they've crossed the link, nor faster than the cap.
        let start = due.max(free_at);
        free_at = start + Duration::from_secs_f64(data.len() as f64 / rate);
        if let Some(wait) = free_at.checked_duration_since(Instant::now()) {
            thread::sleep(wait);
        }
        if to.write_all(&data).is_err() {
            break;
        }
    }
    let _ = to.shutdown(Shutdown::Write);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_delay_and_caps_rate() {
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = echo.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = echo.accept().unwrap();
            let mut buf = vec![0u8; 1 << 16];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 || s.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        });
        let spec = LinkSpec {
            rtt: Duration::from_millis(60),
            rate: 4.0 * 1048576.0,
        };
        let mut s = TcpStream::connect(spawn(target, spec).unwrap()).unwrap();

        let t = Instant::now();
        s.write_all(b"ping").unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).unwrap();
        let rtt = t.elapsed();
        assert!(rtt >= Duration::from_millis(55), "rtt {rtt:?}");

        // 1 MiB at 4 MiB/s should take about 250 ms each way, overlapped: well over 200 ms.
        let t = Instant::now();
        let data = vec![7u8; 1 << 20];
        let mut w = s.try_clone().unwrap();
        let h = thread::spawn(move || w.write_all(&data).unwrap());
        let mut back = vec![0u8; 1 << 20];
        s.read_exact(&mut back).unwrap();
        h.join().unwrap();
        assert!(
            t.elapsed() >= Duration::from_millis(200),
            "took {:?}",
            t.elapsed()
        );
    }
}
