//! vidaa-su - a small root-shell daemon and device tool for VIDAA TVs.
//!
//! The daemon is started as uid 0 by the boot hook, so every shell it
//! spawns is a root shell. It accepts a TCP connection and hands the socket
//! straight to the shell as stdin/stdout/stderr - the telnetd shape, but
//! without needing a telnetd binary on the TV.
//!
//! usage:
//!   vidaa-su [-p PORT] [-c COMMAND] [--pidfile PATH] [--shell PATH]
//!              [--listen ADDR] [--cmd-port PORT] [--allow-any]
//!
//!   -p PORT       TCP port to listen on (default 2323)
//!   -c COMMAND    run COMMAND once through the shell and exit
//!   --pidfile P   write the daemon pid to P (removed on exit)
//!   --shell PATH  shell to run (default /bin/sh)
//!   --listen A    address to bind (default 0.0.0.0)
//!   --cmd-port P  command lane port (default 2324)
//!   --allow-any   accept clients from any address (the default is the
//!                 TV's own home network only)
//!
//! The command lane (the adb-shaped half of the tool) speaks a tiny line
//! protocol on its own port, so file transfer and commands never pay for
//! the interactive shell's echo - which on this hardware is quadratic in
//! the line length and turns a 300 KB upload into minutes:
//!
//!   request   VERB [arguments]\n
//!   reply     "OK <exit> <bytes>\n" followed by exactly <bytes> bytes
//!             or "ERR <message>\n"
//!
//!   PING                       liveness
//!   STATUS                     uptime, kernel, model, daemons, resolver
//!   APPS                       the installed app list
//!   EXEC <command>             run a command, capture stdout and stderr
//!   EXECIN <bytes> <command>   run a command with input on stdin
//!   PULL <path>                read a file off the TV
//!   PUSH <path> <bytes> [mode] write a file onto the TV (raw bytes follow)
//!   REBOOT                     reboot the TV
//!   LAUNCH <app>               start an app by name or app id
//!
//! The lane is a root lane, so it is fenced in: only the TV's own home
//! network is served (--allow-any lifts that), PUSH refuses the repo's
//! never-touch paths, the transfer and output sizes are capped, and a
//! command that outstays its welcome is killed. See README.md
//! for the full table and the reasoning.
//!
//! The same binary is the client:
//!
//!   vidaa-su --host <ip> status
//!   vidaa-su --host <ip> apps
//!   vidaa-su --host <ip> exec 'md5sum /path'
//!   vidaa-su --host <ip> pull /remote/path [local]
//!   vidaa-su --host <ip> push local remote
//!   vidaa-su --host <ip> launch YouTube
//!   vidaa-su --host <ip> reboot
//!
//! No dependencies: std only, so it cross-compiles to a static musl binary
//! with rustc and the rust-lld linker that ships with the toolchain.

use std::fs;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// The TV ships an unusual PATH and no /usr/bin/id or /usr/bin/uname at all,
// so use the set the firmware itself exports (plus /openbox/bin, where the
// per-applet helpers live, and /var/local/bin, where the hook links the
// toybox applets that the firmware left out).
const PATH_ENV: &str = "/usr/local/bin:/usr/local/scripts:/opt/bin:/bin:/usr/bin:/sbin:/usrbin:/openbox/bin:/3rd/bin/wpa_supplicant/common:/var/local/bin";

const DEFAULT_PORT: u16 = 2323;
const DEFAULT_CMD_PORT: u16 = 2324;
const DEFAULT_SHELL: &str = "/bin/sh";
const USAGE: &str = "vidaa-su [-p PORT] [-c COMMAND] [--pidfile PATH] [--shell PATH] [--listen ADDR] [--cmd-port PORT] [--allow-any]\n       vidaa-su --host IP <ping|status|apps|exec|execin|pull|push|reboot|launch> [args]";

/// Hard cap on concurrent root shells. The TV has little RAM and every
/// session costs a shell process plus a thread.
const MAX_SESSIONS: usize = 8;
/// A session thread only waits on a child process, so it does not need the
/// default 2 MiB stack.
const SESSION_STACK: usize = 256 * 1024;
/// A failed accept usually means we are out of file descriptors. Back off
/// and try again: giving up would take the root lane down for good, and
/// nothing on the TV restarts it until the next boot.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(1000);

/// The command lane is a root lane: cap how many clients it serves at
/// once. The TV has about 430 MB free, and every thread costs a stack.
const MAX_CMD_SESSIONS: usize = 4;
/// The biggest file the command lane will read or write. The firmware
/// images alone are 3.6 GB; a client that asks for one must not be able to
/// take the whole TV's memory with it.
const MAX_TRANSFER_BYTES: u64 = 64 * 1024 * 1024;
/// How long a command may run before it is killed. A wedged command must
/// not hold a lane slot for ever.
const EXEC_TIMEOUT: Duration = Duration::from_secs(120);
/// The most output a command may print. The TV has about 430 MB free and a
/// command that prints without limit must not take the whole box with it.
const MAX_EXEC_OUTPUT: usize = 8 * 1024 * 1024;

/// Paths the daemon refuses to write, mirroring the repo's never-touch.json:
/// the OTA lane, the engine's own shell, the read-only system partitions and
/// the raw eMMC. A match is a refusal, never a warning.
const REFUSED_EXACT: &[&str] = &[
    "/var/tvservice/reset_working",
    "/APPS/pkgs/NewUpdatedIPK.txt",
    "/var/local/alvidaa/config.json.bak-nativetest",
    "/var/local/alvidaa/config.json.bak-native-home",
];
const REFUSED_PREFIX: &[&str] = &[
    "/OAD",
    "/APPS/channelA/hisenseUI",
    "/var/local/oem",
    "/opt",
    "/application",
    "/config",
    "/usr/local",
    "/vendor",
    "/hidata",
];

/// Where the firmware keeps the installed app list.
const APPS_FILE: &str = "/APPS/pkgs/appinfo.json";
/// The launch request the command lane writes and the engine-side home
/// component answers.
const LAUNCH_REQUEST: &str = "/var/local/alvidaa/launch.request";
const LAUNCH_ACK: &str = "/var/local/alvidaa/launch.ack";

static SESSIONS: AtomicUsize = AtomicUsize::new(0);
/// Numbers the temp files of concurrent pushes, so two pushes to the same
/// path cannot pick the same name.
static PUSH_SEQ: AtomicUsize = AtomicUsize::new(0);
static CMD_SESSIONS: AtomicUsize = AtomicUsize::new(0);
/// Set by --allow-any: the home-network check on the peers is off.
static ALLOW_ANY: AtomicBool = AtomicBool::new(false);

/// The pidfile path, for the signal handler. A handler cannot lock a mutex
/// safely in general; here the mutex is written once, before the handler is
/// installed, so it is never contended.
static PIDFILE: Mutex<Option<&'static str>> = Mutex::new(None);

const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;

/// Remove the pidfile and leave.
///
/// The daemon has to *stop* on SIGTERM: the deploy path kills the old
/// daemon and starts a new one, and a handler that only deletes the
/// pidfile leaves the old process holding the port - the new one then
/// cannot bind and the lane is gone. _exit is used because it is
/// async-signal-safe: process::exit would run the atexit handlers,
/// which can deadlock on a lock another thread holds.
extern "C" fn on_terminate(_signal: i32) {
    if let Ok(guard) = PIDFILE.lock() {
        if let Some(path) = *guard {
            let _ = fs::remove_file(path);
        }
    }
    unsafe { _exit(0) }
}

extern "C" {
    fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize;
    fn _exit(code: i32) -> !;
}

/// Does this /proc/<pid>/cmdline belong to a running daemon?
///
/// The pidfile lives on the TV's persistent partition, so after a reboot
/// it names a pid that the kernel may have handed to something else
/// entirely. "A process with that pid exists" is NOT "the daemon is
/// up" - that mistake is how a reboot leaves the root lane dead for
/// good. The daemon's own cmdline is "vidaa-su -p PORT ..."; the
/// client half of the same binary is a one-shot that carries --host.
/// The filter is a different binary, so the caller says which name it
/// expects.
fn cmdline_is_daemon(raw: &[u8], binary: &str) -> bool {
    let text = String::from_utf8_lossy(raw);
    let mut args = text.split('\0').filter(|arg| !arg.is_empty());
    let argv0 = match args.next() {
        Some(argv0) => argv0,
        None => return false,
    };
    if !argv0.ends_with(binary) {
        return false;
    }
    !args.any(|arg| arg == "--host")
}

/// Is the daemon running under this pid?
fn pid_is_daemon(pid: u32, binary: &str) -> bool {
    match fs::read(format!("/proc/{}/cmdline", pid)) {
        Ok(raw) => cmdline_is_daemon(&raw, binary),
        Err(_) => false,
    }
}

/// The daemon is a root lane, so it only serves the TV's own home network.
/// The firewall rules cannot do that on this firmware: the INPUT policy is
/// ACCEPT, so a rule that allows the subnet does not stop anybody else.
fn peer_allowed(stream: &TcpStream) -> bool {
    if ALLOW_ANY.load(Ordering::SeqCst) {
        return true;
    }
    let peer = match stream.peer_addr() {
        Ok(peer) => peer,
        Err(_) => return false,
    };
    let local = match stream.local_addr() {
        Ok(local) => local,
        Err(_) => return false,
    };
    match (peer.ip(), local.ip()) {
        (std::net::IpAddr::V4(peer), std::net::IpAddr::V4(local)) => {
            // The same /16: the TV's home network.
            let p = peer.octets();
            let l = local.octets();
            p[0] == l[0] && p[1] == l[1]
        }
        (std::net::IpAddr::V6(peer), std::net::IpAddr::V6(local)) => {
            peer.is_loopback() && local.is_loopback()
        }
        _ => false,
    }
}

/// Normalise a path: drop "." and resolve ".." lexically, so a forbidden
/// prefix cannot hide behind a detour.
fn normalise(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let mut out = String::from("/");
    out.push_str(&parts.join("/"));
    out
}

/// The never-touch rules, in the daemon: a write to one of these paths is
/// refused. Returns the rule that matched.
fn refused_write(path: &str) -> Option<&'static str> {
    let path = normalise(path);
    for rule in REFUSED_EXACT {
        if path == *rule {
            return Some(rule);
        }
    }
    for rule in REFUSED_PREFIX {
        if path == *rule || path.starts_with(&format!("{}/", rule)) {
            return Some(rule);
        }
    }
    if path.starts_with("/dev/mmcblk") {
        return Some("/dev/mmcblk*");
    }
    None
}

#[derive(Debug, PartialEq)]
struct Args {
    port: u16,
    cmd_port: u16,
    listen: String,
    shell: String,
    pidfile: Option<String>,
    one_shot: Option<String>,
    host: Option<String>,
    client: Option<Vec<String>>,
    allow_any: bool,
}

impl Default for Args {
    fn default() -> Args {
        Args {
            port: DEFAULT_PORT,
            cmd_port: DEFAULT_CMD_PORT,
            listen: "0.0.0.0".to_string(),
            shell: DEFAULT_SHELL.to_string(),
            pidfile: None,
            one_shot: None,
            host: None,
            client: None,
            allow_any: false,
        }
    }
}

/// The value that follows a flag.
fn value(argv: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    argv.get(*i)
        .cloned()
        .ok_or_else(|| format!("{} needs a value", flag))
}

/// Parse the command line. Ok(None) means help was asked for.
///
/// Every flag is checked: a bad port or a missing value is an error, not a
/// silent fall back to the default. A daemon that quietly listens on the
/// wrong port is worse than one that refuses to start.
fn parse_args(argv: &[String]) -> Result<Option<Args>, String> {
    let mut args = Args::default();
    let mut i = 1;
    while i < argv.len() {
        match argv[i].as_str() {
            "-p" => {
                let v = value(argv, &mut i, "-p")?;
                args.port = v
                    .parse::<u16>()
                    .map_err(|_| format!("bad port: {}", v))?;
            }
            "--cmd-port" => {
                let v = value(argv, &mut i, "--cmd-port")?;
                args.cmd_port = v
                    .parse::<u16>()
                    .map_err(|_| format!("bad command port: {}", v))?;
            }
            "--listen" => args.listen = value(argv, &mut i, "--listen")?,
            "--allow-any" => args.allow_any = true,
            "--shell" => args.shell = value(argv, &mut i, "--shell")?,
            "--pidfile" => args.pidfile = Some(value(argv, &mut i, "--pidfile")?),
            "-c" => args.one_shot = Some(value(argv, &mut i, "-c")?),
            "--host" => args.host = Some(value(argv, &mut i, "--host")?),
            "-h" | "--help" => return Ok(None),
            other => {
                // The first bare word is the client command; everything after
                // it belongs to that command, not to the flag parser.
                if args.host.is_some() && args.client.is_none() {
                    let mut words = vec![other.to_string()];
                    i += 1;
                    while i < argv.len() {
                        words.push(argv[i].clone());
                        i += 1;
                    }
                    args.client = Some(words);
                    break;
                }
                return Err(format!("unknown option: {}", other));
            }
        }
        i += 1;
    }
    Ok(Some(args))
}

fn shell_cmd(shell: &str, script: Option<&str>) -> Command {
    let mut cmd = Command::new(shell);
    cmd.env("PATH", PATH_ENV)
        .env("HOME", "/root")
        .env("TERM", "xterm")
        .env("USER", "root");
    match script {
        Some(s) => {
            cmd.arg("-c").arg(s);
        }
        None => {
            cmd.arg("-i");
        }
    }
    cmd
}

/// The effective uid, read from /proc/self/status ("Uid:\treal\teff\t...").
fn euid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut f = rest.split_whitespace();
            let real = f.next()?.parse::<u32>().ok()?;
            return Some(f.next().unwrap_or("0").parse::<u32>().unwrap_or(real));
        }
    }
    None
}

/// Write a file so a reader never sees half of it.
///
/// The bytes land on a temp file next to the target and are renamed over
/// it: a push that dies half way leaves the old file, not a broken one.
/// The daemon binary itself is pushed this way, and a half-written binary
/// is a dead root lane.
///
/// The parent directory is checked too: /var/local is world writable, so
/// an app user could make it a symlink and aim the root daemon's write at
/// the OTA lane or the engine's own tree.  The launch request refuses the
/// same thing, so it is refused here as well.
fn write_atomic(path: &str, bytes: &[u8], mode: Option<u32>) -> std::io::Result<()> {
    let target = Path::new(path);
    let parent = target.parent().unwrap_or(Path::new("/"));
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is a symlink - refusing to write through it", parent.display()),
            ));
        }
    }
    let seq = PUSH_SEQ.fetch_add(1, Ordering::SeqCst);
    let temp = parent.join(format!(".alvidaa-push-{}-{}", std::process::id(), seq));
    let written = (|| -> std::io::Result<()> {
        fs::write(&temp, bytes)?;
        if let Some(bits) = mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temp, fs::Permissions::from_mode(bits))?;
        }
        fs::rename(&temp, target)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temp);
    }
    written
}

/// One session: the socket becomes the shell's stdin/stdout/stderr.
fn serve(stream: TcpStream, shell: &str) {
    // A prompt or a short command is a small write; send it at once instead
    // of waiting for Nagle to coalesce it.
    let _ = stream.set_nodelay(true);

    let sock: OwnedFd = unsafe { OwnedFd::from_raw_fd(stream.into_raw_fd()) };
    let sock_file = File::from(sock);

    let mut cmd = shell_cmd(shell, None);
    // Hand the shell the socket itself. Nothing is copied through user
    // space, and the shell sees EOF the moment the client goes away, so a
    // dropped client cannot leave an orphaned root shell behind.
    let clone = || match sock_file.try_clone() {
        Ok(f) => Some(f),
        Err(e) => {
            eprintln!("vidaa-su: dup failed: {}", e);
            None
        }
    };
    let (Some(stdin_fd), Some(stdout_fd), Some(stderr_fd)) = (clone(), clone(), clone()) else {
        return;
    };
    cmd.stdin(Stdio::from(stdin_fd))
        .stdout(Stdio::from(stdout_fd))
        .stderr(Stdio::from(stderr_fd));

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("vidaa-su: spawn failed: {}", e);
            return;
        }
    };
    // The child holds its own copies now.
    drop(sock_file);

    let _ = child.wait();
}

// --- the command lane -----------------------------------------------------

/// Read one line from the stream, without the newline. A line that is too
/// long is an error with a message, not a dropped connection: the client
/// deserves to know why.
fn read_line(stream: &mut TcpStream, limit: usize) -> Result<String, String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => return Err("the command lane closed".to_string()),
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                if byte[0] != b'\r' {
                    line.push(byte[0]);
                }
                if line.len() > limit {
                    return Err(format!("the request line is over the {} byte limit", limit));
                }
            }
            Err(error) => return Err(format!("cannot read: {}", error)),
        }
    }
    Ok(String::from_utf8_lossy(&line).trim().to_string())
}

fn reply(stream: &mut TcpStream, exit: i32, payload: &[u8]) {
    let head = format!("OK {} {}\n", exit, payload.len());
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    let _ = stream.write_all(payload);
    let _ = stream.flush();
}

fn reply_err(stream: &mut TcpStream, message: &str) {
    let _ = stream.write_all(format!("ERR {}\n", message).as_bytes());
    let _ = stream.flush();
}

/// Run a command and capture its output. The shell runs non-interactively
/// here: no prompt, no echo, so the output is exactly what the command
/// printed.
///
/// stdout and stderr share one socket, so a command that fills the error
/// pipe cannot deadlock against a full output pipe. The socket is read
/// without blocking, so a background job that keeps it open cannot turn a
/// finished command into a timeout. The output is capped: the TV has about
/// 430 MB free and a command that prints without limit must not take the
/// whole box with it.
fn run_capture(shell: &str, command: &str, input: Option<&[u8]>) -> (String, i32) {
    let (child_end, mut parent_end) = match UnixStream::pair() {
        Ok(pair) => pair,
        Err(error) => return (format!("cannot make a socket pair: {}\n", error), -1),
    };
    let error_end = match child_end.try_clone() {
        Ok(clone) => clone,
        Err(error) => return (format!("cannot clone the socket: {}\n", error), -1),
    };
    let mut child = match Command::new(shell)
        .arg("-c")
        .arg(command)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::from(File::from(OwnedFd::from(child_end))))
        .stderr(Stdio::from(File::from(OwnedFd::from(error_end))))
        .spawn()
    {
        Ok(child) => child,
        Err(error) => return (format!("cannot run {}: {}\n", shell, error), -1),
    };
    // The input goes in on its own thread: a command that never reads its
    // input must not block us before it starts.
    if let Some(bytes) = input {
        if let Some(mut stdin) = child.stdin.take() {
            let payload = bytes.to_vec();
            thread::spawn(move || {
                let _ = stdin.write_all(&payload);
                let _ = stdin.flush();
                // Dropping stdin closes the pipe: the command sees EOF.
            });
        }
    }
    let _ = parent_end.set_nonblocking(true);
    let stop = Arc::new(AtomicBool::new(false));
    let truncated = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let reader = {
        let stop = Arc::clone(&stop);
        let truncated = Arc::clone(&truncated);
        thread::spawn(move || {
            let mut text: Vec<u8> = Vec::new();
            let mut buffer = [0u8; 8192];
            loop {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                match parent_end.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(n) => {
                        if text.len() + n > MAX_EXEC_OUTPUT {
                            let room = MAX_EXEC_OUTPUT - text.len();
                            text.extend_from_slice(&buffer[..room]);
                            truncated.store(true, Ordering::SeqCst);
                            break;
                        }
                        text.extend_from_slice(&buffer[..n]);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
            let _ = tx.send(());
            String::from_utf8_lossy(&text).to_string()
        })
    };
    // Wait for the command itself, not for its output.
    let deadline = Instant::now() + EXEC_TIMEOUT;
    let mut status = None;
    loop {
        match child.try_wait() {
            Ok(Some(done)) => {
                status = Some(done);
                break;
            }
            Ok(None) => {}
            Err(_) => break,
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            stop.store(true, Ordering::SeqCst);
            let mut text = reader.join().unwrap_or_default();
            text.push_str(&format!(
                "\n[command timed out after {}s]\n",
                EXEC_TIMEOUT.as_secs()
            ));
            return (text, 124);
        }
        thread::sleep(Duration::from_millis(50));
    }
    // Let the last of the output arrive. A background job that kept the
    // socket open never reaches EOF, so the wait is bounded.
    let drained = rx.recv_timeout(Duration::from_millis(2000)).is_ok();
    if !drained {
        stop.store(true, Ordering::SeqCst);
    }
    let mut text = reader.join().unwrap_or_default();
    if truncated.load(Ordering::SeqCst) {
        text.push_str(&format!(
            "\n[output stopped at {} bytes]\n",
            MAX_EXEC_OUTPUT
        ));
    }
    let code = status.and_then(|s| s.code()).unwrap_or(-1);
    (text, code)
}

/// One field of an app entry, as the firmware writes it. The value may be
/// a quoted string with a comma in it ("TV, Browser"), so the text is
/// scanned instead of being split on commas.
fn json_field(entry: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let at = entry.find(&needle)?;
    let rest = &entry[at + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if let Some(body) = after.strip_prefix('"') {
        let mut value = String::new();
        let mut chars = body.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    if let Some(next) = chars.next() {
                        value.push(next);
                    }
                }
                '"' => return Some(value),
                other => value.push(other),
            }
        }
        return None;
    }
    // A bare value, e.g. a number.
    let end = after.find([',', '}']).unwrap_or(after.len());
    Some(after[..end].trim().to_string())
}

/// The installed apps, as the firmware records them: a JSON array of
/// objects with a Name and an AppId. Parsed by hand - the TV has no json
/// parser and the daemon has no dependencies.
fn app_list_from(text: &str) -> Vec<(String, String)> {
    let mut apps = Vec::new();
    for entry in text.split('{').skip(1) {
        let name = json_field(entry, "Name").unwrap_or_default();
        let id = json_field(entry, "AppId").unwrap_or_default();
        if !name.is_empty() {
            apps.push((name, id));
        }
    }
    apps
}

fn app_list() -> Vec<(String, String)> {
    match fs::read_to_string(APPS_FILE) {
        Ok(text) => app_list_from(&text),
        Err(_) => Vec::new(),
    }
}

fn status_payload() -> String {
    let mut out = String::new();
    let uptime = fs::read_to_string("/proc/uptime")
        .map(|text| text.split_whitespace().next().unwrap_or("?").to_string())
        .unwrap_or_else(|_| "?".to_string());
    out.push_str(&format!("uptime: {}\n", uptime));
    let kernel = fs::read_to_string("/proc/version")
        .map(|text| text.split_whitespace().next().unwrap_or("?").to_string())
        .unwrap_or_else(|_| "?".to_string());
    out.push_str(&format!("kernel: {}\n", kernel));
    let model = fs::read_to_string("/APPS/ModelInfo.ini")
        .ok()
        .and_then(|text| {
            text.lines()
                .find(|line| line.to_ascii_lowercase().contains("model"))
                .map(|line| line.trim().to_string())
        })
        .unwrap_or_else(|| "unknown".to_string());
    out.push_str(&format!("model: {}\n", model));
    out.push_str(&format!("euid: {}\n", euid().unwrap_or(0)));
    out.push_str(&format!("pid: {}\n", std::process::id()));
    let resolver = fs::read_to_string("/etc/resolv.conf")
        .ok()
        .and_then(|text| {
            text.lines()
                .find(|line| line.starts_with("nameserver"))
                .map(|line| line.trim().to_string())
        })
        .unwrap_or_else(|| "unknown".to_string());
    out.push_str(&format!("resolver: {}\n", resolver));
    // The filter is "present" only when the pid in its pidfile is a live
    // filter: after a reboot the pidfile still names a pid, and the kernel
    // may have handed it to something else.
    let filter_pid = fs::read_to_string("/var/local/vidaa-adblocker/vidaa-adblocker.pid")
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok());
    out.push_str(&format!(
        "dns_filter: {}\n",
        match filter_pid {
            Some(pid) if pid_is_daemon(pid, "vidaa-adblocker") => "present",
            _ => "absent",
        }
    ));
    out.push_str(&format!("apps: {}\n", app_list().len()));
    out
}

/// Write a launch request and wait for the engine-side home component to
/// answer it. The engine owns app starts (the apc service), so the request
/// travels through the file the home component polls.
fn launch_app(name: &str) -> (String, i32) {
    let apps = app_list();
    let wanted = name.to_ascii_lowercase();
    let mut chosen: Option<(String, String)> = None;
    for (app_name, app_id) in &apps {
        if app_name.to_ascii_lowercase() == wanted || app_id == name {
            chosen = Some((app_name.clone(), app_id.clone()));
            break;
        }
    }
    let (app_name, app_id) = match chosen {
        Some(found) => found,
        None => {
            let names: Vec<String> = apps.iter().map(|(n, _)| n.clone()).collect();
            return (
                format!("no app named '{}' (installed: {})\n", name, names.join(", ")),
                2,
            );
        }
    };
    let nonce = format!("{}-{}", std::process::id(), now_millis());
    let request = format!(
        "{{\"id\":\"{}\",\"name\":\"{}\",\"appId\":\"{}\"}}",
        nonce, app_name, app_id
    );
    // The request directory may not exist yet, and /var/local is world
    // writable: an app user could pre-create the directory as a symlink and
    // aim the root daemon's write somewhere else. Refuse that.
    let dir = Path::new(LAUNCH_REQUEST)
        .parent()
        .unwrap_or(Path::new("/var/local"))
        .to_path_buf();
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return (
                format!("{} is a symlink - refusing to use it\n", dir.display()),
                1,
            );
        }
        Ok(meta) if !meta.is_dir() => {
            return (
                format!("{} is not a directory - refusing to use it\n", dir.display()),
                1,
            );
        }
        Ok(_) => {}
        Err(_) => {
            if let Err(error) = fs::create_dir_all(&dir) {
                return (
                    format!("cannot create {}: {}\n", dir.display(), error),
                    1,
                );
            }
        }
    }
    let _ = fs::remove_file(LAUNCH_ACK);
    if let Err(error) = fs::write(LAUNCH_REQUEST, request.as_bytes()) {
        return (format!("cannot write {}: {}\n", LAUNCH_REQUEST, error), 1);
    }
    // The home component polls; give it a few seconds to answer. The wait
    // holds a command lane slot, so it must stay short.
    for _ in 0..40 {
        thread::sleep(Duration::from_millis(250));
        if let Ok(text) = fs::read_to_string(LAUNCH_ACK) {
            if text.contains(&nonce) {
                let _ = fs::remove_file(LAUNCH_REQUEST);
                return (text, 0);
            }
        }
    }
    // Nobody answered: take the request back, so it cannot fire a stale
    // launch later, when the owner is not looking.
    let _ = fs::remove_file(LAUNCH_REQUEST);
    (
        format!(
            "launch request for {} (appId {}) was written to {} but nobody answered it\n",
            app_name, app_id, LAUNCH_REQUEST
        ),
        3,
    )
}

fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Handle one command-lane connection.
fn handle_cmd(mut stream: TcpStream, shell: &str) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    let request = match read_line(&mut stream, 8192) {
        Ok(request) => request,
        Err(message) => {
            reply_err(&mut stream, &message);
            return;
        }
    };
    let mut parts = request.splitn(2, ' ');
    let verb = parts.next().unwrap_or("").to_ascii_uppercase();
    let rest = parts.next().unwrap_or("").trim().to_string();
    match verb.as_str() {
        "PING" => reply(&mut stream, 0, b"pong"),
        "STATUS" => reply(&mut stream, 0, status_payload().as_bytes()),
        "APPS" => match fs::read(APPS_FILE) {
            Ok(bytes) => reply(&mut stream, 0, &bytes),
            Err(error) => reply_err(&mut stream, &format!("cannot read {}: {}", APPS_FILE, error)),
        },
        "EXEC" => {
            let (text, code) = run_capture(shell, &rest, None);
            reply(&mut stream, code, text.as_bytes());
        }
        "EXECIN" => {
            // EXECIN <bytes> <command>: the payload is the command's input.
            // It arrives after a ready line, the same way PUSH does.
            let mut split = rest.splitn(2, ' ');
            let size: u64 = match split.next().and_then(|v| v.trim().parse().ok()) {
                Some(size) => size,
                None => {
                    reply_err(&mut stream, "EXECIN needs <bytes> <command>");
                    return;
                }
            };
            let command = split.next().unwrap_or("").trim().to_string();
            if command.is_empty() {
                reply_err(&mut stream, "EXECIN needs <bytes> <command>");
                return;
            }
            if size > MAX_TRANSFER_BYTES {
                reply_err(
                    &mut stream,
                    &format!("{} bytes is over the {} byte limit", size, MAX_TRANSFER_BYTES),
                );
                return;
            }
            if stream.write_all(b"OK 0 0\n").is_err() {
                return;
            }
            let mut payload = vec![0u8; size as usize];
            if stream.read_exact(&mut payload).is_err() {
                reply_err(&mut stream, "short execin payload");
                return;
            }
            let (text, code) = run_capture(shell, &command, Some(&payload));
            reply(&mut stream, code, text.as_bytes());
        }
        "PULL" => match fs::metadata(&rest) {
            Ok(meta) if meta.len() > MAX_TRANSFER_BYTES => reply_err(
                &mut stream,
                &format!(
                    "{} is {} bytes, over the {} byte limit",
                    rest,
                    meta.len(),
                    MAX_TRANSFER_BYTES
                ),
            ),
            Ok(_) => match fs::read(&rest) {
                Ok(bytes) => reply(&mut stream, 0, &bytes),
                Err(error) => reply_err(&mut stream, &format!("cannot read {}: {}", rest, error)),
            },
            Err(error) => reply_err(&mut stream, &format!("cannot read {}: {}", rest, error)),
        },
        "PUSH" => {
            // PUSH <path> <bytes> [mode=0755]
            let fields: Vec<&str> = rest.rsplitn(2, ' ').collect();
            let last = fields.first().copied().unwrap_or("").trim().to_string();
            let (size_text, path, mode) = match last.strip_prefix("mode=") {
                Some(bits) => {
                    let head: Vec<&str> = fields
                        .get(1)
                        .copied()
                        .unwrap_or("")
                        .rsplitn(2, ' ')
                        .collect();
                    let size = head.first().copied().unwrap_or("").trim().to_string();
                    let path = head.get(1).copied().unwrap_or("").trim().to_string();
                    (size, path, Some(bits.to_string()))
                }
                None => (
                    last.clone(),
                    fields.get(1).copied().unwrap_or("").trim().to_string(),
                    None,
                ),
            };
            let size: u64 = match size_text.parse().ok() {
                Some(size) => size,
                None => {
                    reply_err(&mut stream, "PUSH needs <path> <bytes> [mode=0755]");
                    return;
                }
            };
            if path.is_empty() {
                reply_err(&mut stream, "PUSH needs <path> <bytes> [mode=0755]");
                return;
            }
            if size > MAX_TRANSFER_BYTES {
                reply_err(
                    &mut stream,
                    &format!(
                        "{} bytes is over the {} byte limit",
                        size, MAX_TRANSFER_BYTES
                    ),
                );
                return;
            }
            // The never-touch rules apply here too: a write to the OTA
            // lane, the engine's own shell or a raw partition is a
            // refusal, not a warning.
            if let Some(rule) = refused_write(&path) {
                reply_err(
                    &mut stream,
                    &format!("refusing to write {} (never-touch rule {})", path, rule),
                );
                return;
            }
            // Ready: the client sends exactly <bytes> raw bytes next.
            if stream.write_all(b"OK 0 0\n").is_err() {
                return;
            }
            let mut buffer = vec![0u8; size as usize];
            if stream.read_exact(&mut buffer).is_err() {
                reply_err(&mut stream, "short push payload");
                return;
            }
            // A pushed script arrives without the exec bit unless the
            // client asks for it.
            let bits = mode.as_deref().and_then(|m| u32::from_str_radix(m, 8).ok());
            match write_atomic(&path, &buffer, bits) {
                Ok(()) => reply(&mut stream, 0, format!("{}\n", buffer.len()).as_bytes()),
                Err(error) => reply_err(&mut stream, &format!("cannot write {}: {}", path, error)),
            }
        }
        "REBOOT" => {
            reply(&mut stream, 0, b"rebooting\n");
            let _ = Command::new("/bin/reboot").spawn();
        }
        "LAUNCH" => {
            let (text, code) = launch_app(&rest);
            reply(&mut stream, code, text.as_bytes());
        }
        other => reply_err(&mut stream, &format!("unknown command: {}", other)),
    }
    let _ = stream.shutdown(Shutdown::Both);
}

fn serve_cmd(listener: TcpListener, shell: &str) {
    eprintln!(
        "vidaa-su: command lane on {}",
        listener.local_addr().map(|a| a.to_string()).unwrap_or_default()
    );
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if !peer_allowed(&stream) {
                    eprintln!("vidaa-su: refused a command client outside the home network");
                    continue;
                }
                // Same discipline as the shell lane: a cap and a small stack.
                while CMD_SESSIONS.load(Ordering::SeqCst) >= MAX_CMD_SESSIONS {
                    eprintln!("vidaa-su: command lane is full, waiting");
                    thread::sleep(Duration::from_millis(200));
                }
                CMD_SESSIONS.fetch_add(1, Ordering::SeqCst);
                let shell = shell.to_string();
                let builder = thread::Builder::new().stack_size(SESSION_STACK);
                let spawned = builder.spawn(move || {
                    handle_cmd(stream, &shell);
                    CMD_SESSIONS.fetch_sub(1, Ordering::SeqCst);
                });
                if spawned.is_err() {
                    CMD_SESSIONS.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(_) => thread::sleep(ACCEPT_BACKOFF),
        }
    }
}

// --- the client half ------------------------------------------------------

fn cmd_connect(host: &str, port: u16) -> Result<TcpStream, String> {
    use std::net::ToSocketAddrs;
    let address = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {}: {}", host, e))?
        .next()
        .ok_or_else(|| format!("no address for {}", host))?;
    TcpStream::connect_timeout(&address, Duration::from_secs(10))
        .map_err(|e| format!("cannot connect to {}: {}", address, e))
}

/// Read a framed answer: "OK <exit> <bytes>\n" and then exactly <bytes>
/// bytes. "ERR <message>\n" is an error.
fn read_framed(stream: &mut TcpStream) -> Result<(i32, Vec<u8>), String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => return Err("the command lane closed".to_string()),
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                line.push(byte[0]);
            }
            Err(e) => return Err(format!("cannot read: {}", e)),
        }
    }
    let head = String::from_utf8_lossy(&line).trim().to_string();
    if let Some(message) = head.strip_prefix("ERR ") {
        return Err(message.to_string());
    }
    let fields: Vec<&str> = head.split_whitespace().collect();
    if fields.len() < 3 || fields[0] != "OK" {
        return Err(format!("bad reply: {}", head));
    }
    let code: i32 = fields[1].parse().map_err(|_| "bad exit status".to_string())?;
    let length: usize = fields[2].parse().map_err(|_| "bad length".to_string())?;
    if length as u64 > MAX_TRANSFER_BYTES {
        return Err(format!("the lane claims {} bytes, over the limit", length));
    }
    let mut payload = vec![0u8; length];
    if length > 0 {
        stream
            .read_exact(&mut payload)
            .map_err(|e| format!("cannot read the payload: {}", e))?;
    }
    Ok((code, payload))
}

/// Send a request and read the framed answer.
fn cmd_request(host: &str, port: u16, request: &str) -> Result<(i32, Vec<u8>), String> {
    let mut stream = cmd_connect(host, port)?;
    stream
        .write_all(format!("{}\n", request).as_bytes())
        .map_err(|e| format!("cannot send: {}", e))?;
    read_framed(&mut stream)
}

/// Run a command with input: the payload is the command's standard input.
fn do_execin(
    host: &str,
    port: u16,
    command: &str,
    data: &[u8],
) -> Result<(i32, Vec<u8>), String> {
    let mut stream = cmd_connect(host, port)?;
    stream
        .write_all(format!("EXECIN {} {}\n", data.len(), command).as_bytes())
        .map_err(|e| format!("cannot send: {}", e))?;
    // The ready line comes first, then the payload, then the answer.
    read_framed(&mut stream)?;
    stream
        .write_all(data)
        .map_err(|e| format!("cannot send the payload: {}", e))?;
    let _ = stream.flush();
    read_framed(&mut stream)
}

/// Push a local file onto the TV. The command lane takes the payload as
/// raw bytes after the ready line, so nothing is base64-encoded and nothing
/// travels through a shell.
fn do_push(host: &str, port: u16, args: &[String]) -> Result<i32, String> {
    if args.len() < 2 {
        return Err("push needs <local> <remote> [mode=0755]".to_string());
    }
    let data = fs::read(&args[0]).map_err(|e| format!("cannot read {}: {}", args[0], e))?;
    let mut stream = cmd_connect(host, port)?;
    let mode = match args.get(2) {
        Some(mode) => format!(" mode={}", mode.trim_start_matches("0o")),
        None => String::new(),
    };
    let request = format!("PUSH {} {}{}\n", args[1], data.len(), mode);
    if stream.write_all(request.as_bytes()).is_err() {
        return Err("cannot send the push request".to_string());
    }
    // The ready line arrives first, then the payload, then the answer.
    read_framed(&mut stream)?;
    if stream.write_all(&data).is_err() {
        return Err("cannot send the payload".to_string());
    }
    let _ = stream.flush();
    let (code, payload) = read_framed(&mut stream)?;
    let answer = String::from_utf8_lossy(&payload).trim().to_string();
    if code == 0 {
        println!("{} -> {} ({})", args[0], args[1], answer);
        Ok(0)
    } else {
        Err(format!("push failed: {}", answer))
    }
}

fn client(host: &str, port: u16, argv: &[String]) -> i32 {
    let command = argv.first().map(|s| s.as_str()).unwrap_or("");
    let args: Vec<String> = argv.iter().skip(1).cloned().collect();
    let result = match command {
        "ping" => cmd_request(host, port, "PING").map(|(_, payload)| {
            println!("{}", String::from_utf8_lossy(&payload).trim());
            0
        }),
        "status" => cmd_request(host, port, "STATUS").map(|(_, payload)| {
            print!("{}", String::from_utf8_lossy(&payload));
            0
        }),
        "apps" => cmd_request(host, port, "APPS").map(|(_, payload)| {
            print!("{}", String::from_utf8_lossy(&payload));
            0
        }),
        "exec" => {
            let command_line = args.join(" ");
            if command_line.is_empty() {
                Err("exec needs a command".to_string())
            } else {
                cmd_request(host, port, &format!("EXEC {}", command_line)).map(|(code, payload)| {
                    print!("{}", String::from_utf8_lossy(&payload));
                    code
                })
            }
        }
        "pull" => {
            if args.is_empty() {
                Err("pull needs <remote> [local]".to_string())
            } else {
                cmd_request(host, port, &format!("PULL {}", args[0])).map(|(_, payload)| {
                    let local = args.get(1).cloned().unwrap_or_else(|| {
                        args[0].rsplit('/').next().unwrap_or("pulled").to_string()
                    });
                    match fs::write(&local, &payload) {
                        Ok(()) => {
                            println!("{} -> {} ({} bytes)", args[0], local, payload.len());
                            0
                        }
                        Err(error) => {
                            eprintln!("cannot write {}: {}", local, error);
                            1
                        }
                    }
                })
            }
        }
        "push" => do_push(host, port, &args),
        "execin" => {
            // execin <file> <command>: the file is the command's input.
            if args.len() < 2 {
                Err("execin needs <file> <command>".to_string())
            } else {
                match fs::read(&args[0]) {
                    Ok(data) => {
                        let command = args[1..].join(" ");
                        do_execin(host, port, &command, &data).map(|(code, payload)| {
                            print!("{}", String::from_utf8_lossy(&payload));
                            code
                        })
                    }
                    Err(e) => Err(format!("cannot read {}: {}", args[0], e)),
                }
            }
        }
        "reboot" => cmd_request(host, port, "REBOOT").map(|(_, payload)| {
            print!("{}", String::from_utf8_lossy(&payload));
            0
        }),
        "launch" => {
            if args.is_empty() {
                Err("launch needs an app name or id".to_string())
            } else {
                cmd_request(host, port, &format!("LAUNCH {}", args.join(" "))).map(|(code, payload)| {
                    print!("{}", String::from_utf8_lossy(&payload));
                    code
                })
            }
        }
        "" => Err("a command is needed".to_string()),
        other => Err(format!(
            "unknown command: {} (try: ping status apps exec execin pull push reboot launch)",
            other
        )),
    };
    match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("vidaa-su: {}", error);
            1
        }
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let args = match parse_args(&argv) {
        Ok(Some(args)) => args,
        Ok(None) => {
            println!("{}", USAGE);
            return;
        }
        Err(message) => {
            eprintln!("vidaa-su: {}", message);
            eprintln!("{}", USAGE);
            std::process::exit(2);
        }
    };

    ALLOW_ANY.store(args.allow_any, Ordering::SeqCst);

    // Client mode: --host means "drive that TV", not "run here".
    if let Some(host) = &args.host {
        let command = args.client.clone().unwrap_or_default();
        let code = client(host, args.cmd_port, &command);
        std::process::exit(code);
    }

    if let Some(script) = &args.one_shot {
        let mut cmd = shell_cmd(&args.shell, Some(script));
        let status = cmd.status();
        std::process::exit(status.map(|s| s.code().unwrap_or(1)).unwrap_or(1));
    }

    // The pidfile says a daemon is running. It must not outlive the
    // daemon: a stale one makes the health check believe a daemon is up.
    // A Drop guard cannot do that - the daemon ends in process::exit,
    // which skips destructors - so a signal handler removes the file.
    let _pidfile = match &args.pidfile {
        Some(path) => {
            // One daemon per TV: a pidfile that holds a live *daemon* means
            // the daemon is already up. A pid that is alive but belongs
            // to something else means the pidfile is stale - after a
            // reboot the kernel hands the old pid to another process -
            // and the daemon must take it over, not refuse to start.
            if let Ok(text) = fs::read_to_string(path) {
                if let Ok(pid) = text.trim().parse::<u32>() {
                    if pid_is_daemon(pid, "vidaa-su") {
                        eprintln!("vidaa-su: already running (pid {})", pid);
                        std::process::exit(2);
                    }
                    eprintln!(
                        "vidaa-su: stale pidfile (pid {} is not this daemon) - taking over",
                        pid
                    );
                }
            }
            let kept: &'static str = Box::leak(path.clone().into_boxed_str());
            if let Ok(mut guard) = PIDFILE.lock() {
                *guard = Some(kept);
            }
            unsafe {
                signal(SIGTERM, on_terminate);
                signal(SIGINT, on_terminate);
            }
            Some(kept)
        }
        None => None,
    };

    let listener = match TcpListener::bind((args.listen.as_str(), args.port)) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("vidaa-su: cannot bind {}: {}", args.port, error);
            std::process::exit(2);
        }
    };
    eprintln!(
        "vidaa-su: listening on {}:{} (shell {}, pid {}, uid {})",
        args.listen,
        args.port,
        args.shell,
        std::process::id(),
        euid().unwrap_or(0)
    );

    // The pidfile is written only now: a daemon that cannot bind must not
    // leave its pid behind, or the health check would believe in a daemon
    // that never started.
    if let Some(path) = &args.pidfile {
        if let Err(error) = fs::write(path, format!("{}\n", std::process::id())) {
            eprintln!("vidaa-su: cannot write pidfile {}: {}", path, error);
            std::process::exit(2);
        }
    }

    // The command lane is a second listener: the shell lane stays exactly as
    // it was, and the adb-shaped half never pays for the shell's echo.
    match TcpListener::bind((args.listen.as_str(), args.cmd_port)) {
        Ok(cmd_listener) => {
            let shell = args.shell.clone();
            thread::spawn(move || serve_cmd(cmd_listener, &shell));
        }
        Err(error) => {
            eprintln!(
                "vidaa-su: command lane not available on {}: {}",
                args.cmd_port, error
            );
        }
    }

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if !peer_allowed(&stream) {
                    eprintln!("vidaa-su: refused a shell client outside the home network");
                    continue;
                }
                while SESSIONS.load(Ordering::SeqCst) >= MAX_SESSIONS {
                    eprintln!("vidaa-su: session limit reached, waiting");
                    thread::sleep(Duration::from_millis(200));
                }
                SESSIONS.fetch_add(1, Ordering::SeqCst);
                let shell = args.shell.clone();
                let builder = thread::Builder::new().stack_size(SESSION_STACK);
                let spawned = builder.spawn(move || {
                    serve(stream, &shell);
                    SESSIONS.fetch_sub(1, Ordering::SeqCst);
                });
                if spawned.is_err() {
                    SESSIONS.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(error) => {
                // A failed accept usually means we are out of file
                // descriptors. Back off and try again: giving up would
                // take the root lane down for good.
                eprintln!("vidaa-su: accept failed: {}", error);
                thread::sleep(ACCEPT_BACKOFF);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_the_server_flags() {
        let a = parse_args(&argv(&["vidaa-su", "-p", "2323", "--cmd-port", "2324"]))
            .unwrap()
            .unwrap();
        assert_eq!(a.port, 2323);
        assert_eq!(a.cmd_port, 2324);
    }

    #[test]
    fn rejects_a_bad_port() {
        assert!(parse_args(&argv(&["vidaa-su", "-p", "abc"])).is_err());
        assert!(parse_args(&argv(&["vidaa-su", "-p", "99999"])).is_err());
        assert!(parse_args(&argv(&["vidaa-su", "-p", "0"])).is_ok());
    }

    #[test]
    fn rejects_a_missing_value() {
        assert!(parse_args(&argv(&["vidaa-su", "--pidfile"])).is_err());
        assert!(parse_args(&argv(&["vidaa-su", "-c"])).is_err());
        assert!(parse_args(&argv(&["vidaa-su", "--wat"])).is_err());
        assert!(parse_args(&argv(&["vidaa-su", "--help"])).unwrap().is_none());
    }

    #[test]
    fn parses_the_client_form() {
        let a = parse_args(&argv(&[
            "vidaa-su", "--host", "192.168.0.11", "pull", "/etc/passwd", "out.txt",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(a.host.as_deref(), Some("192.168.0.11"));
        assert_eq!(
            a.client.unwrap(),
            vec![
                "pull".to_string(),
                "/etc/passwd".to_string(),
                "out.txt".to_string()
            ]
        );
    }

    #[test]
    fn a_client_command_without_a_host_is_an_error() {
        assert!(parse_args(&argv(&["vidaa-su", "status"])).is_err());
    }

    #[test]
    fn the_command_lane_answers_a_ping() {
        // The framing is the contract between the two halves of the tool, so
        // it gets a test that would fail if the header changed.
        use std::net::TcpListener as Listener;
        let listener = match Listener::bind("127.0.0.1:0") {
            Ok(listener) => listener,
            Err(_) => return, // no loopback in this sandbox: nothing to prove
        };
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                handle_cmd(stream, "/bin/sh");
            }
        });
        let mut stream = match TcpStream::connect(("127.0.0.1", port)) {
            Ok(stream) => stream,
            Err(_) => return,
        };
        assert!(stream.write_all(b"PING\n").is_ok());
        let mut answer = Vec::new();
        let mut byte = [0u8; 1];
        while answer.len() < 32 {
            match stream.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {
                    answer.push(byte[0]);
                    if answer.ends_with(b"pong\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let text = String::from_utf8_lossy(&answer).to_string();
        assert!(text.starts_with("OK 0 4\n"), "unexpected header: {}", text);
        assert!(text.trim_end().ends_with("pong"), "unexpected body: {}", text);
    }

    /// Start the command lane on a free port.
    fn start_lane() -> Option<u16> {
        use std::net::TcpListener as Listener;
        let listener = match Listener::bind("127.0.0.1:0") {
            Ok(listener) => listener,
            Err(_) => return None,
        };
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        thread::spawn(move || {
            for stream in listener.incoming() {
                match stream {
                    Ok(stream) => handle_cmd(stream, "/bin/sh"),
                    Err(_) => break,
                }
            }
        });
        Some(port)
    }

    /// Send one request and read the framed answer.
    fn ask(port: u16, request: &str) -> (i32, String) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream
            .write_all(format!("{}\n", request).as_bytes())
            .expect("send");
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match stream.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {
                    if byte[0] == b'\n' {
                        break;
                    }
                    line.push(byte[0]);
                }
                Err(_) => break,
            }
        }
        let head = String::from_utf8_lossy(&line).trim().to_string();
        let fields: Vec<&str> = head.split_whitespace().collect();
        let code: i32 = fields.get(1).and_then(|v| v.parse().ok()).unwrap_or(-1);
        let length: usize = fields.get(2).and_then(|v| v.parse().ok()).unwrap_or(0);
        let mut payload = vec![0u8; length];
        if length > 0 {
            stream.read_exact(&mut payload).expect("payload");
        }
        (code, String::from_utf8_lossy(&payload).to_string())
    }

    #[test]
    fn reads_the_app_list() {
        // The shape the firmware writes: a JSON array of objects.
        let apps = app_list_from(r#"[{"Name": "TV Browser", "AppId": "16", "Main": ""}]"#);
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].0, "TV Browser");
        assert_eq!(apps[0].1, "16");
    }

    #[test]
    fn reads_an_app_name_with_a_comma_in_it() {
        // Splitting the entry on commas breaks the name and leaves the
        // closing brace in the id.
        let apps = app_list_from(r#"[{"Name": "TV, Browser", "AppId": "16"}]"#);
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].0, "TV, Browser");
        assert_eq!(apps[0].1, "16");
    }

    #[test]
    fn a_daemon_cmdline_is_recognised() {
        let raw = b"/var/local/vidaa-su\0-p\02323\0--pidfile\0/var/local/vidaa-su.pid\0";
        assert!(cmdline_is_daemon(raw, "vidaa-su"));
    }

    #[test]
    fn the_client_half_is_not_the_daemon() {
        // The same binary in client mode must never be mistaken for the
        // daemon, or a stale pidfile would lock the lane out.
        let raw = b"/var/local/vidaa-su\0--host\0192.0.2.107\0status\0";
        assert!(!cmdline_is_daemon(raw, "vidaa-su"));
    }

    #[test]
    fn another_program_is_not_the_daemon() {
        let raw = b"/usr/sbin/mosquitto\0-c\0/etc/mosquitto.conf\0";
        assert!(!cmdline_is_daemon(raw, "vidaa-su"));
        assert!(!cmdline_is_daemon(b"", "vidaa-su"));
    }

    #[test]
    fn the_filter_daemon_is_recognised_by_its_own_name() {
        // The status line reads the filter's pidfile, but the check used
        // to insist on the su binary's name, so dns_filter could never
        // report "present" and the health check always looked broken.
        let raw = b"/var/local/vidaa-adblocker/vidaa-adblocker\0--listen\0127.0.0.1\0";
        assert!(cmdline_is_daemon(raw, "vidaa-adblocker"));
        assert!(!cmdline_is_daemon(raw, "vidaa-su"));
    }

    #[test]
    fn refuses_the_never_touch_paths() {
        assert_eq!(refused_write("/dev/mmcblk0p41"), Some("/dev/mmcblk*"));
        assert_eq!(refused_write("/OAD/pkgs/download/pkg.ipk"), Some("/OAD"));
        assert_eq!(
            refused_write("/var/local/alvidaa/../../../OAD/x"),
            Some("/OAD")
        );
        assert_eq!(
            refused_write("/APPS/channelA/hisenseUI/index.html"),
            Some("/APPS/channelA/hisenseUI")
        );
        // The launcher's own paths stay writable.
        assert!(refused_write("/var/local/alvidaa/config.json").is_none());
        assert!(refused_write(
            "/APPS/channelA/operation-ui/apps/launcher/js/app.js"
        )
        .is_none());
    }

    #[test]
    fn the_command_lane_runs_a_command() {
        let port = match start_lane() {
            Some(port) => port,
            None => return,
        };
        let (code, text) = ask(port, "EXEC echo hello; exit 3");
        assert_eq!(code, 3);
        assert!(text.contains("hello"), "unexpected output: {}", text);
    }

    #[test]
    fn a_background_job_does_not_hold_the_command() {
        // The job keeps the output pipe open, but the command itself is
        // finished: the answer must not wait for the timeout.
        let port = match start_lane() {
            Some(port) => port,
            None => return,
        };
        let start = std::time::Instant::now();
        let (code, _) = ask(port, "EXEC sleep 30 &");
        assert_eq!(code, 0);
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "the command waited for the background job"
        );
    }

    #[test]
    fn the_command_lane_pushes_and_pulls() {
        let port = match start_lane() {
            Some(port) => port,
            None => return,
        };
        let path = format!("/tmp/vidaa-su-test-{}", std::process::id());
        let _ = fs::remove_file(&path);
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream
            .write_all(format!("PUSH {} {}\n", path, 5).as_bytes())
            .expect("send");
        // The ready line comes first.
        let mut byte = [0u8; 1];
        let mut head = String::new();
        loop {
            stream.read_exact(&mut byte).expect("ready");
            if byte[0] == b'\n' {
                break;
            }
            head.push(byte[0] as char);
        }
        assert!(head.starts_with("OK"), "unexpected ready line: {}", head);
        stream.write_all(b"hello").expect("payload");
        let (code, text) = ask(port, &format!("PULL {}", path));
        assert_eq!(code, 0);
        assert_eq!(text, "hello");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_push_writes_the_file_atomically() {
        let dir = format!("/tmp/vidaa-su-atomic-{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let path = format!("{}/target", dir);
        write_atomic(&path, b"new", Some(0o755)).expect("write");
        assert_eq!(fs::read(&path).expect("read"), b"new");
        // the mode the client asked for
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(&path).expect("meta").permissions().mode() & 0o777
        };
        assert_eq!(mode, 0o755);
        // no temp file is left behind
        let leftovers: Vec<String> = fs::read_dir(&dir)
            .expect("read_dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".alvidaa-push"))
            .collect();
        assert!(leftovers.is_empty(), "temp files left: {:?}", leftovers);
        // a write through a symlinked parent is refused
        let link = format!("{}/link", dir);
        std::os::unix::fs::symlink("/tmp", &link).expect("symlink");
        let refused = write_atomic(&format!("{}/through", link), b"x", None);
        assert!(
            refused.is_err(),
            "a write through a symlinked parent must be refused"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
