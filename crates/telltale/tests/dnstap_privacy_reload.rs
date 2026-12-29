//! REQ: OBS-007, OBS-003 (ADR-343) — a reload that changes `[telemetry.qlog] privacy_level` reaches the
//! running dnstap output: runs the node binary with a dnstap reader on loopback, asks a name, edits the
//! level, sends SIGHUP, and asks another one.

#![allow(clippy::expect_used, clippy::panic)] // test helpers

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

/// Stopped when the test ends, however it ends.
struct Node(Child);

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// One frame of the stream; `None` for a control frame.
fn frame(s: &mut TcpStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len)?;
    let control = u32::from_be_bytes(len) == 0;
    if control {
        s.read_exact(&mut len)?;
    }
    let mut body = vec![0; usize::try_from(u32::from_be_bytes(len)).unwrap_or(0)];
    s.read_exact(&mut body)?;
    Ok((!control).then_some(body))
}

/// A dnstap reader: takes one connection and passes on its data frames.
fn reader(listener: TcpListener) -> Receiver<Vec<u8>> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let Ok((mut s, _)) = listener.accept() else {
            return;
        };
        // READY, answered with ACCEPT for the same content type; START comes as a control frame.
        let _ = frame(&mut s);
        let kind = b"protobuf:dnstap.Dnstap";
        let len = u32::try_from(kind.len()).unwrap_or(0);
        let mut accept = Vec::new();
        for n in [0, 12 + len, 1, 1, len] {
            accept.extend_from_slice(&n.to_be_bytes());
        }
        accept.extend_from_slice(kind);
        let _ = s.write_all(&accept);
        while let Ok(f) = frame(&mut s) {
            if let Some(f) = f
                && tx.send(f).is_err()
            {
                return;
            }
        }
    });
    rx
}

/// An A query for `<label>.tap.test`; true when an answer comes back within 2 s.
fn ask(port: u16, label: &str) -> bool {
    let s = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let mut q = vec![0x52, 0x10, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in [label, "tap", "test"] {
        q.push(u8::try_from(l.len()).unwrap_or(0));
        q.extend_from_slice(l.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    let mut buf = [0u8; 1500];
    s.send_to(&q, ("127.0.0.1", port)).is_ok() && matches!(s.recv(&mut buf), Ok(n) if n > 12)
}

fn has(frame: &[u8], what: &[u8]) -> bool {
    frame.windows(what.len()).any(|w| w == what)
}

/// The frames up to one about `label` (that one last).
fn until(rx: &Receiver<Vec<u8>>, label: &str, log: &Path) -> Vec<Vec<u8>> {
    let mut got = Vec::new();
    loop {
        let Ok(f) = rx.recv_timeout(Duration::from_secs(30)) else {
            let log = std::fs::read_to_string(log).unwrap_or_default();
            panic!("no copy of {label}; the node's log:\n{log}");
        };
        let last = has(&f, label.as_bytes());
        got.push(f);
        if last {
            return got;
        }
    }
}

#[test]
fn obs_007_a_reload_changes_what_dnstap_says_of_clients() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (cfg, log) = (dir.path().join("t.toml"), dir.path().join("node.log"));
    let tap = TcpListener::bind("127.0.0.1:0").expect("bind");
    let tap_at = tap.local_addr().expect("addr");
    let dns = UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .expect("a free port")
        .port();
    let write = |level: u8| {
        let text = format!(
            "[node]\ndata_dir = \"{}\"\n[[listen]]\nproto = \"udp\"\naddr = \"127.0.0.1:{dns}\"\n\
             [[upstream]]\nname = \"up\"\nurl = \"udp://127.0.0.1:9\"\n\
             [[record]]\nname = \"*.tap.test\"\ntype = \"A\"\nvalue = \"192.0.2.10\"\n\
             [telemetry.metrics]\nenabled = false\n[api]\nenabled = false\n\
             [telemetry.qlog]\nprivacy_level = {level}\n\
             [telemetry.dnstap]\naddress = \"tcp://{tap_at}\"\n",
            dir.path().join("data").display()
        );
        std::fs::write(&cfg, text).expect("write config");
    };
    write(0);
    let copies = reader(tap);
    let node = Node(
        Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args(["run", "-c"])
            .arg(&cfg)
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log).expect("log file"))
            .spawn()
            .expect("start"),
    );
    let read_log = || std::fs::read_to_string(&log).unwrap_or_default();
    let started = Instant::now();
    while !ask(dns, "ready") {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "never answered; {}",
            read_log()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let set_level = |level: u8| {
        let reloads = || read_log().matches("configuration reloaded").count();
        let before = reloads();
        write(level);
        let hup = Command::new("kill")
            .args(["-HUP", &node.0.id().to_string()])
            .status()
            .expect("kill");
        assert!(hup.success(), "kill -HUP");
        let started = Instant::now();
        while reloads() <= before {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "no reload; {}",
                read_log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    // `query_address` (field 4) with 127.0.0.1.
    let client = [0x22, 4, 127, 0, 0, 1];

    assert!(ask(dns, "atzero"));
    let got = until(&copies, "atzero", &log);
    assert!(has(got.last().expect("a frame"), &client), "level 0");

    set_level(2);
    assert!(ask(dns, "attwo"));
    let got = until(&copies, "attwo", &log);
    assert!(!has(got.last().expect("a frame"), &client), "level 2");

    set_level(3);
    assert!(ask(dns, "atthree"));
    set_level(0);
    assert!(ask(dns, "again"));
    let got = until(&copies, "again", &log);
    assert!(!got.iter().any(|f| has(f, b"atthree")), "level 3");
    assert!(has(got.last().expect("a frame"), &client), "level 0 again");
}
