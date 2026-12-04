//! End-to-end tests over real TCP on loopback.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use flux::hash::{hex, sha256};
use flux::proto::*;
use flux::{SendOptions, Server, send};

const CHUNK: u32 = MIN_CHUNK; // 64 KiB keeps tests fast while exercising many chunks

fn data(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u32).wrapping_mul(2654435761).rotate_left(seed as u32) as u8 ^ seed)
        .collect()
}

fn opts(streams: usize) -> SendOptions {
    SendOptions {
        streams,
        chunk_size: CHUNK,
        ..Default::default()
    }
}

fn server(dir: &Path) -> SocketAddr {
    Server::bind("127.0.0.1:0", dir).unwrap().spawn()
}

fn part_files(dir: &Path) -> usize {
    fs::read_dir(dir.join(".flux"))
        .map(|r| {
            r.flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "part"))
                .count()
        })
        .unwrap_or(0)
}

#[test]
fn roundtrip_edge_sizes_and_stream_counts() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let addr = server(dst.path());
    let c = CHUNK as usize;
    for (i, len) in [0, 1, c - 1, c, c + 1, c * 10 + c / 2]
        .into_iter()
        .enumerate()
    {
        for streams in [1, 4, 8] {
            let name = format!("f{i}-{streams}.bin");
            let body = data(len, i as u8 + streams as u8);
            fs::write(src.path().join(&name), &body).unwrap();
            let r = send(&src.path().join(&name), addr, &opts(streams)).unwrap();
            assert_eq!(r.remote_name, name);
            assert_eq!(r.sha256, hex(&sha256(&body)));
            assert_eq!(r.size, len as u64);
            assert_eq!(fs::read(dst.path().join(&name)).unwrap(), body, "{name}");
        }
    }
    assert_eq!(part_files(dst.path()), 0, "no partial files left behind");
}

#[test]
fn interrupted_transfer_resumes_without_resending() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let addr = server(dst.path());
    let body = data(CHUNK as usize * 40, 7);
    let file = src.path().join("big.bin");
    fs::write(&file, &body).unwrap();

    let err = send(
        &file,
        addr,
        &SendOptions {
            max_chunks: Some(12),
            ..opts(4)
        },
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("resume"), "{err:#}");
    assert!(!dst.path().join("big.bin").exists());

    let r = send(&file, addr, &opts(4)).unwrap();
    assert!(r.chunks_skipped >= 8, "skipped only {}", r.chunks_skipped);
    assert_eq!(r.chunks_sent + r.chunks_skipped, 40);
    assert_eq!(fs::read(dst.path().join("big.bin")).unwrap(), body);
}

#[test]
fn resume_survives_a_receiver_restart() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let body = data(CHUNK as usize * 30, 3);
    let file = src.path().join("restart.bin");
    fs::write(&file, &body).unwrap();

    let first = server(dst.path());
    assert!(
        send(
            &file,
            first,
            &SendOptions {
                max_chunks: Some(10),
                ..opts(2)
            }
        )
        .is_err()
    );
    // Wait until the first receiver has persisted the chunks it got.
    let deadline = Instant::now() + Duration::from_secs(5);
    let state = || {
        fs::read_dir(dst.path().join(".flux"))
            .unwrap()
            .flatten()
            .find(|e| e.path().extension().is_some_and(|x| x == "json"))
    };
    while Instant::now() < deadline {
        if let Some(e) = state() {
            let v: serde_json::Value =
                serde_json::from_slice(&fs::read(e.path()).unwrap()).unwrap();
            if v["done"]["count"].as_u64().unwrap_or(0) >= 8 {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    // A brand-new receiver process on the same folder picks the transfer up from disk.
    let second = server(dst.path());
    let r = send(&file, second, &opts(2)).unwrap();
    assert!(r.chunks_skipped >= 8, "skipped only {}", r.chunks_skipped);
    assert_eq!(fs::read(dst.path().join("restart.bin")).unwrap(), body);
}

#[test]
fn same_name_gets_a_numbered_copy() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let addr = server(dst.path());
    let file = src.path().join("photo.heic");
    fs::write(&file, b"first").unwrap();
    send(&file, addr, &opts(1)).unwrap();
    fs::write(&file, b"second version").unwrap();
    let r = send(&file, addr, &opts(1)).unwrap();
    assert_eq!(r.remote_name, "photo (1).heic");
    assert_eq!(fs::read(dst.path().join("photo.heic")).unwrap(), b"first");
    assert_eq!(
        fs::read(dst.path().join("photo (1).heic")).unwrap(),
        b"second version"
    );
}

// ---- Raw-protocol tests: a misbehaving or malicious sender ----

fn control(addr: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    write_hello(&mut s, KIND_CONTROL).unwrap();
    s
}

fn offer(s: &mut TcpStream, id: &str, name: &str, size: u64) -> Ctrl {
    send_ctrl(
        s,
        &Ctrl::Offer {
            id: id.into(),
            name: name.into(),
            size,
            chunk_size: CHUNK,
        },
    )
    .unwrap();
    recv_ctrl(s).unwrap()
}

fn data_conn(addr: SocketAddr, id: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    write_hello(&mut s, KIND_DATA).unwrap();
    s.write_all(id.as_bytes()).unwrap();
    s
}

fn send_chunk(s: &mut TcpStream, index: u64, payload: &[u8], hash: [u8; 32]) -> u8 {
    s.write_all(
        &ChunkHeader {
            index,
            len: payload.len() as u32,
            sha256: hash,
        }
        .encode(),
    )
    .unwrap();
    s.write_all(payload).unwrap();
    let mut st = [0u8; 1];
    s.read_exact(&mut st).unwrap();
    st[0]
}

const ID: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn path_traversal_and_bad_names_are_refused() {
    let dst = tempfile::tempdir().unwrap();
    let addr = server(dst.path());
    for name in [
        "../evil.sh",
        "..\\evil.bat",
        "/etc/passwd",
        "sub/dir.txt",
        "CON",
        "a:b",
    ] {
        let mut s = control(addr);
        assert!(
            matches!(offer(&mut s, ID, name, 10), Ctrl::Reject { .. }),
            "{name}"
        );
    }
    assert!(!dst.path().parent().unwrap().join("evil.sh").exists());
    let mut s = control(addr);
    assert!(matches!(
        offer(&mut s, "not-hex", "ok.txt", 10),
        Ctrl::Reject { .. }
    ));
}

#[test]
fn corrupted_and_out_of_range_chunks_are_refused() {
    let dst = tempfile::tempdir().unwrap();
    let addr = server(dst.path());
    let body = data(CHUNK as usize * 2, 1);
    let mut c = control(addr);
    assert!(matches!(
        offer(&mut c, ID, "x.bin", body.len() as u64),
        Ctrl::Accept { .. }
    ));

    let mut d = data_conn(addr, ID);
    let first = &body[..CHUNK as usize];
    assert_eq!(
        send_chunk(&mut d, 0, first, [0; 32]),
        STATUS_BAD_HASH,
        "wrong hash"
    );
    assert_eq!(
        send_chunk(&mut d, 0, first, sha256(first)),
        STATUS_OK,
        "retry succeeds"
    );
    assert_eq!(
        send_chunk(&mut d, 9, first, sha256(first)),
        STATUS_REJECTED,
        "index out of range"
    );

    // Unknown transfer id on a data connection.
    let mut d2 = data_conn(addr, "ffffffffffffffffffffffffffffffff");
    let mut st = [0u8; 1];
    d2.read_exact(&mut st).unwrap();
    assert_eq!(st[0], STATUS_REJECTED);
}

#[test]
fn whole_file_hash_mismatch_discards_the_file() {
    let dst = tempfile::tempdir().unwrap();
    let addr = server(dst.path());
    let body = data(CHUNK as usize + 100, 2);
    let mut c = control(addr);
    assert!(matches!(
        offer(&mut c, ID, "y.bin", body.len() as u64),
        Ctrl::Accept { .. }
    ));
    let mut d = data_conn(addr, ID);
    for (i, chunk) in body.chunks(CHUNK as usize).enumerate() {
        assert_eq!(
            send_chunk(&mut d, i as u64, chunk, sha256(chunk)),
            STATUS_OK
        );
    }
    d.write_all(&ChunkHeader::end().encode()).unwrap();
    drop(d);
    send_ctrl(
        &mut c,
        &Ctrl::Finish {
            sha256: "00".repeat(32),
        },
    )
    .unwrap();
    assert!(matches!(recv_ctrl(&mut c).unwrap(), Ctrl::Error { .. }));
    assert!(!dst.path().join("y.bin").exists());
    assert_eq!(part_files(dst.path()), 0);
}

#[test]
fn finish_before_all_chunks_is_an_error() {
    let dst = tempfile::tempdir().unwrap();
    let addr = server(dst.path());
    let mut c = control(addr);
    assert!(matches!(
        offer(&mut c, ID, "z.bin", CHUNK as u64 * 3),
        Ctrl::Accept { .. }
    ));
    send_ctrl(
        &mut c,
        &Ctrl::Finish {
            sha256: "00".repeat(32),
        },
    )
    .unwrap();
    match recv_ctrl(&mut c).unwrap() {
        Ctrl::Error { reason } => assert!(reason.contains("3 of 3 chunks"), "{reason}"),
        other => panic!("{other:?}"),
    }
}
