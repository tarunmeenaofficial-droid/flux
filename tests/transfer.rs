//! End-to-end tests over real TCP on loopback, with and without TLS.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use flux::hash::{hex, sha256};
use flux::proto::*;
use flux::{Identity, SendOptions, Server, Trust, send};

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
        trust: Trust::Plain,
        ..Default::default()
    }
}

fn server(dir: &Path) -> SocketAddr {
    Server::bind("127.0.0.1:0", dir).unwrap().spawn()
}

fn tls_server(dir: &Path) -> (SocketAddr, Identity) {
    let id = Identity::generate().unwrap();
    let addr = Server::bind("127.0.0.1:0", dir)
        .unwrap()
        .tls(&id, false)
        .unwrap()
        .spawn();
    (addr, id)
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
fn roundtrip_edge_sizes_stream_counts_and_windows() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let addr = server(dst.path());
    let c = CHUNK as usize;
    for (i, len) in [0, 1, c - 1, c, c + 1, c * 10 + c / 2]
        .into_iter()
        .enumerate()
    {
        for (streams, window) in [(1, 1), (4, 8), (8, 3)] {
            let name = format!("f{i}-{streams}-{window}.bin");
            let body = data(len, i as u8 + streams as u8);
            fs::write(src.path().join(&name), &body).unwrap();
            let r = send(
                &src.path().join(&name),
                addr,
                &SendOptions {
                    window,
                    ..opts(streams)
                },
            )
            .unwrap();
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
            window: 1,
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
                window: 1,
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
                serde_json::from_slice(&fs::read(e.path()).unwrap()).unwrap_or_default();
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

// ---- TLS, pinning and authentication ----

#[test]
fn tls_transfer_with_pinned_fingerprint() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let (addr, id) = tls_server(dst.path());
    let body = data(CHUNK as usize * 9 + 5, 11);
    fs::write(src.path().join("secret.pdf"), &body).unwrap();
    let o = SendOptions {
        trust: Trust::Pinned(id.fingerprint()),
        ..opts(4)
    };
    let r = send(&src.path().join("secret.pdf"), addr, &o).unwrap();
    assert_eq!(r.fingerprint, Some(id.fingerprint()));
    assert_eq!(fs::read(dst.path().join("secret.pdf")).unwrap(), body);
}

#[test]
fn wrong_fingerprint_is_refused_before_any_data() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let (addr, _) = tls_server(dst.path());
    fs::write(src.path().join("a.bin"), b"hello").unwrap();
    let impostor = Identity::generate().unwrap().fingerprint();
    let err = send(
        &src.path().join("a.bin"),
        addr,
        &SendOptions {
            trust: Trust::Pinned(impostor),
            ..opts(1)
        },
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("does not match"), "{err:#}");
    assert!(!dst.path().join("a.bin").exists());
}

#[test]
fn trust_on_first_use_remembers_and_detects_a_changed_receiver() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let known = src.path().join("known_hosts");
    let file = src.path().join("b.bin");
    fs::write(&file, b"tofu").unwrap();
    let id = Identity::generate().unwrap();
    let listener = Server::bind("127.0.0.1:0", dst.path()).unwrap();
    let addr = listener.local_addr();
    listener.tls(&id, false).unwrap().spawn();

    let o = SendOptions {
        trust: Trust::KnownHosts(known.clone()),
        ..opts(1)
    };
    let first = send(&file, addr, &o).unwrap();
    assert!(first.first_contact);
    assert!(
        fs::read_to_string(&known)
            .unwrap()
            .contains(&hex(&id.fingerprint()))
    );
    let second = send(&file, addr, &o).unwrap();
    assert!(
        !second.first_contact,
        "second run uses the saved fingerprint"
    );

    // Same address, different identity: must be refused (like SSH's host-key warning).
    let other = tempfile::tempdir().unwrap();
    let (addr2, _) = tls_server(other.path());
    let rewritten = fs::read_to_string(&known)
        .unwrap()
        .replace(&addr.to_string(), &addr2.to_string());
    fs::write(&known, rewritten).unwrap();
    let err = send(&file, addr2, &o).unwrap_err();
    assert!(format!("{err:#}").contains("identity changed"), "{err:#}");
}

#[test]
fn tls_only_receiver_refuses_plain_senders() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let (addr, _) = tls_server(dst.path());
    fs::write(src.path().join("c.bin"), b"plain").unwrap();
    let err = send(&src.path().join("c.bin"), addr, &opts(1)).unwrap_err();
    assert!(format!("{err:#}").contains("only accepts TLS"), "{err:#}");
}

#[test]
fn secret_is_enforced() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let addr = Server::bind("127.0.0.1:0", dst.path())
        .unwrap()
        .secret(Some("open sesame".into()))
        .spawn();
    let file = src.path().join("d.bin");
    fs::write(&file, b"guarded").unwrap();
    for wrong in [None, Some("open sesam".to_string())] {
        let err = send(
            &file,
            addr,
            &SendOptions {
                secret: wrong,
                ..opts(1)
            },
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("secret"), "{err:#}");
    }
    send(
        &file,
        addr,
        &SendOptions {
            secret: Some("open sesame".into()),
            ..opts(1)
        },
    )
    .unwrap();
    assert_eq!(fs::read(dst.path().join("d.bin")).unwrap(), b"guarded");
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
            secret: None,
        },
    )
    .unwrap();
    recv_ctrl(s).unwrap()
}

fn accept_token(reply: Ctrl) -> String {
    match reply {
        Ctrl::Accept { token, .. } => token,
        other => panic!("expected accept, got {other:?}"),
    }
}

fn data_conn(addr: SocketAddr, token: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    write_hello(&mut s, KIND_DATA).unwrap();
    s.write_all(token.as_bytes()).unwrap();
    s
}

fn write_chunk(s: &mut TcpStream, index: u64, payload: &[u8], hash: [u8; 32]) {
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
}

fn status(s: &mut TcpStream) -> u8 {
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
fn pipelined_acks_and_bad_chunks() {
    let dst = tempfile::tempdir().unwrap();
    let addr = server(dst.path());
    let body = data(CHUNK as usize * 3, 1);
    let mut c = control(addr);
    let token = accept_token(offer(&mut c, ID, "x.bin", body.len() as u64));
    let chunks: Vec<&[u8]> = body.chunks(CHUNK as usize).collect();

    // Three chunks in flight at once, the middle one corrupted: acks come back in order.
    let mut d = data_conn(addr, &token);
    write_chunk(&mut d, 0, chunks[0], sha256(chunks[0]));
    write_chunk(&mut d, 1, chunks[1], [0; 32]);
    write_chunk(&mut d, 2, chunks[2], sha256(chunks[2]));
    assert_eq!(
        [status(&mut d), status(&mut d), status(&mut d)],
        [STATUS_OK, STATUS_BAD_HASH, STATUS_OK]
    );
    write_chunk(&mut d, 1, chunks[1], sha256(chunks[1]));
    assert_eq!(status(&mut d), STATUS_OK, "resent chunk accepted");
    write_chunk(&mut d, 9, chunks[0], sha256(chunks[0]));
    assert_eq!(status(&mut d), STATUS_REJECTED, "index out of range");
}

#[test]
fn data_without_a_valid_session_token_is_refused() {
    let dst = tempfile::tempdir().unwrap();
    let addr = server(dst.path());
    let mut c = control(addr);
    let token = accept_token(offer(&mut c, ID, "w.bin", CHUNK as u64));
    // Knowing the (guessable) transfer id is not enough: the token is random per session.
    let mut d = data_conn(addr, ID);
    assert_eq!(status(&mut d), STATUS_REJECTED);
    let mut d = data_conn(addr, &"f".repeat(TOKEN_LEN));
    assert_eq!(status(&mut d), STATUS_REJECTED);
    // The token dies with its control session.
    drop(c);
    std::thread::sleep(Duration::from_millis(100));
    let mut d = data_conn(addr, &token);
    assert_eq!(status(&mut d), STATUS_REJECTED);
}

#[test]
fn whole_file_hash_mismatch_discards_the_file() {
    let dst = tempfile::tempdir().unwrap();
    let addr = server(dst.path());
    let body = data(CHUNK as usize + 100, 2);
    let mut c = control(addr);
    let token = accept_token(offer(&mut c, ID, "y.bin", body.len() as u64));
    let mut d = data_conn(addr, &token);
    for (i, chunk) in body.chunks(CHUNK as usize).enumerate() {
        write_chunk(&mut d, i as u64, chunk, sha256(chunk));
        assert_eq!(status(&mut d), STATUS_OK);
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
    accept_token(offer(&mut c, ID, "z.bin", CHUNK as u64 * 3));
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
