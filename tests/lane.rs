//! The whole feature, end to end: the lanes sleep when nobody uses them,
//! and the knock on the wake port opens them again.
//!
//! This is an integration test on purpose. It runs the real daemon and the
//! real client - the two halves of the same binary - so the handshake, the
//! idle timer and the knock are exercised the way the TV runs them, not the
//! way the unit tests imagine them.

use std::fs;
use std::io::Read;
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

const TOKEN: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// A free port on the loopback.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("addr").port()
}

/// Is the port open?
fn is_open(port: u16) -> bool {
    TcpStream::connect_timeout(
        &format!("127.0.0.1:{}", port).parse().expect("addr"),
        Duration::from_millis(500),
    )
    .is_ok()
}

/// The daemon under test, killed when the test ends.
///
/// A failed assertion must not leave the daemon running: it would keep
/// its ports, and the next run would find them taken - which is how a
/// flaky test becomes a flaky *machine*.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Run the client and give back what it printed.
fn client(port: u16, wake_port: u16, token_path: &str, command: &str) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_vidaa-su"))
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--cmd-port")
        .arg(port.to_string())
        .arg("--wake-port")
        .arg(wake_port.to_string())
        .arg("--token-file")
        .arg(token_path)
        .arg(command)
        .output()
        .expect("client");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).trim().to_string(),
    )
}

#[test]
fn the_lanes_sleep_and_the_knock_wakes_them() {
    let dir = format!("/tmp/vidaa-su-lane-{}", std::process::id());
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("dir");
    let token_path = format!("{}/token", dir);
    fs::write(&token_path, format!("{}\n", TOKEN)).expect("token");
    let state_path = format!("{}/state", dir);
    let port = free_port();
    let wake_port = free_port();

    // The daemon's own log is kept: a test that fails has to leave
    // the evidence behind, not just a number.
    let log_path = format!("{}/daemon.log", dir);
    let log = fs::File::create(&log_path).expect("log");
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_vidaa-su"))
            .arg("-p")
            .arg(free_port().to_string())
            .arg("--cmd-port")
            .arg(port.to_string())
            .arg("--listen")
            .arg("127.0.0.1")
            .arg("--token-file")
            .arg(&token_path)
            .arg("--state-file")
            .arg(&state_path)
            .arg("--wake-port")
            .arg(wake_port.to_string())
            .arg("--idle-secs")
            .arg("2")
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .spawn()
            .expect("daemon"),
    );

    // The lane comes up, and the client with the token gets in.
    let mut up = false;
    for _ in 0..60 {
        thread::sleep(Duration::from_millis(100));
        if is_open(port) {
            up = true;
            break;
        }
    }
    assert!(up, "the lane did not come up");

    // The state file has to say awake as soon as the lane is open: the
    // supervisor reads it, and a stale "asleep" in it makes the
    // supervisor take the firewall rule away from a lane that is up.
    let state = fs::read_to_string(&state_path).unwrap_or_default();
    assert!(
        state.contains("shell awake") && state.contains("command awake"),
        "the state file does not say awake: {}",
        state
    );

    let (ok, answer) = client(port, wake_port, &token_path, "ping");
    assert!(ok, "the client was refused: {}", answer);
    assert_eq!(answer, "pong", "unexpected answer: {}", answer);

    // It goes to sleep when nobody uses it.
    let mut closed = false;
    for _ in 0..80 {
        thread::sleep(Duration::from_millis(100));
        if !is_open(port) {
            closed = true;
            break;
        }
    }
    assert!(
        closed,
        "the lane stayed open after the idle window: {}",
        fs::read_to_string(&log_path).unwrap_or_default()
    );
    // The port goes before the state file says so: the firewall rule
    // goes with the port, and only then does the state say asleep.  So
    // the state is read with a little patience - reading it once would
    // catch the daemon between the two.
    let mut state = String::new();
    for _ in 0..50 {
        state = fs::read_to_string(&state_path).unwrap_or_default();
        if state.contains("command asleep") {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        state.contains("command asleep"),
        "the state file does not say asleep: {}\n{}",
        state,
        fs::read_to_string(&log_path).unwrap_or_default()
    );

    // The client's knock wakes it again, and the client carries on.
    let (ok, answer) = client(port, wake_port, &token_path, "ping");
    assert!(ok, "the knock did not wake the lane: {}", answer);
    assert_eq!(answer, "pong", "unexpected answer: {}", answer);

    drop(daemon);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_client_that_hangs_up_does_not_lock_the_peer_out() {
    // A port check, a scanner or a probe opens the lane and goes away
    // without answering the challenge.  That is not a guess: five of
    // them used to lock the owner's own host out of its own lane.
    let dir = format!("/tmp/vidaa-su-silent-{}", std::process::id());
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("dir");
    let token_path = format!("{}/token", dir);
    fs::write(&token_path, format!("{}\n", TOKEN)).expect("token");
    let port = free_port();
    let wake_port = free_port();

    let mut daemon = Daemon(Command::new(env!("CARGO_BIN_EXE_vidaa-su"))
        .arg("-p")
        .arg(free_port().to_string())
        .arg("--cmd-port")
        .arg(port.to_string())
        .arg("--listen")
        .arg("127.0.0.1")
        .arg("--token-file")
        .arg(&token_path)
        .arg("--state-file")
        .arg(format!("{}/state", dir))
        .arg("--wake-port")
        .arg(wake_port.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("daemon"),
    );

    let mut up = false;
    for _ in 0..60 {
        thread::sleep(Duration::from_millis(100));
        if is_open(port) {
            up = true;
            break;
        }
    }
    assert!(up, "the lane did not come up");

    // Seven connections that never answer: more than the lockout needs.
    for _ in 0..7 {
        if let Ok(stream) = TcpStream::connect_timeout(
            &format!("127.0.0.1:{}", port).parse().expect("addr"),
            Duration::from_millis(500),
        ) {
            let mut challenge = [0u8; 64];
            let mut handle = &stream;
            let _ = handle.read(&mut challenge);
            drop(stream);
        }
        thread::sleep(Duration::from_millis(50));
    }

    // The client with the token still gets in.
    let (ok, answer) = client(port, wake_port, &token_path, "ping");
    assert!(ok, "the peer was locked out by silent connections: {}", answer);
    assert_eq!(answer, "pong");

    drop(daemon);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_client_without_the_token_is_refused() {
    let dir = format!("/tmp/vidaa-su-noauth-{}", std::process::id());
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("dir");
    let token_path = format!("{}/token", dir);
    fs::write(&token_path, format!("{}\n", TOKEN)).expect("token");
    let other_path = format!("{}/other", dir);
    fs::write(
        &other_path,
        "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100\n",
    )
    .expect("token");
    let port = free_port();
    let wake_port = free_port();

    let mut daemon = Daemon(Command::new(env!("CARGO_BIN_EXE_vidaa-su"))
        .arg("-p")
        .arg(free_port().to_string())
        .arg("--cmd-port")
        .arg(port.to_string())
        .arg("--listen")
        .arg("127.0.0.1")
        .arg("--token-file")
        .arg(&token_path)
        .arg("--state-file")
        .arg(format!("{}/state", dir))
        .arg("--wake-port")
        .arg(wake_port.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("daemon"),
    );

    let mut up = false;
    for _ in 0..60 {
        thread::sleep(Duration::from_millis(100));
        if is_open(port) {
            up = true;
            break;
        }
    }
    assert!(up, "the lane did not come up");

    let (ok, _) = client(port, wake_port, &other_path, "ping");
    assert!(!ok, "a client with the wrong token was let in");

    let (ok, answer) = client(port, wake_port, &token_path, "ping");
    assert!(ok, "the client with the right token was refused");
    assert_eq!(answer, "pong");

    drop(daemon);
    let _ = fs::remove_dir_all(&dir);
}
