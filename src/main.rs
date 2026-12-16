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

mod crypto;

use std::fs;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU16, AtomicUsize, Ordering};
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
const USAGE: &str = "vidaa-su [-p PORT] [-c COMMAND] [--pidfile PATH] [--shell PATH] [--listen ADDR]\n              [--cmd-port PORT] [--allow-any] [--token-file PATH] [--no-auth]\n              [--idle-secs N] [--wake-port N] [--state-file PATH] [--session-secs N]\n       vidaa-su --host IP <ping|status|apps|exec|execin|pull|push|reboot|launch> [args]";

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

/// How long the lanes stay open without a client. Fifteen minutes: long
/// enough for a session of work, short enough that the root lane is not
/// there for the rest of the day.
const DEFAULT_IDLE_SECS: u64 = 900;
/// The UDP port the wake knock arrives on. The lane sleeps, but this one
/// port stays open - it accepts a knock and nothing else.
const DEFAULT_WAKE_PORT: u16 = 2325;
/// The token file: the secret both ends share. The client proves it knows
/// it with an HMAC over a fresh nonce, so the secret never crosses the wire.
const DEFAULT_TOKEN_FILE: &str = "/var/local/root-only/vidaa-su.token";
/// The state file the firewall reads: "awake" or "asleep". The TV's own
/// hardening loop opens the ports only while the daemon says it is awake.
/// It lives outside the root-only directory, because that one is made
/// immutable and a daemon cannot write into an immutable directory.
const DEFAULT_STATE_FILE: &str = "/var/local/vidaa-su.state";
/// The longest a root shell session may live. A session that is left open
/// by accident does not stay a root shell for the rest of the day.
const DEFAULT_SESSION_SECS: u64 = 1800;
/// The context the auth HMAC is computed over.
const AUTH_CONTEXT: &str = "vidaa-su-v1";
/// The context the wake knock's HMAC is computed over.
const WAKE_CONTEXT: &str = "vidaa-su-wake";
/// How long a wake challenge is good for. The client answers it at once,
/// and a challenge nobody answered is dropped.
const WAKE_CHALLENGE_SECS: u64 = 30;
/// How many handshakes may be in flight on one lane at a time.
///
/// A session slot is taken only after the handshake succeeds, so a client
/// that connects and says nothing cannot take a slot away from the owner.
/// The pending count is what stops that client from flooding the lane
/// with threads instead.
const MAX_PENDING: usize = 16;
/// The firewall chain the wake rule goes into. This is the vendor's own
/// chain on this firmware, and it ends in DROP.
const DEFAULT_FW_CHAIN: &str = "FIREWALL_IN_EULAON";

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
/// The handshakes in flight, per lane. A session slot is taken only after
/// the handshake succeeds - a client that hangs up must not be able to
/// hold the lane's slots away from the owner.
static PENDING_SHELL: AtomicUsize = AtomicUsize::new(0);
static PENDING_CMD: AtomicUsize = AtomicUsize::new(0);
/// Set by --allow-any: the home-network check on the peers is off.
static ALLOW_ANY: AtomicBool = AtomicBool::new(false);
/// The last moment a client did something, per lane.
///
/// A **monotonic** clock, not the wall clock.  The TV's clock starts at the
/// epoch and jumps to the real time when the cloud or NTP sets it, and a
/// wall clock would make the idle timer fire the moment the clock jumps -
/// which is exactly what happens at every boot.
///
/// The lanes are counted separately: the command lane going idle must not
/// close a shell lane that is still busy.
static LANE_ACTIVITY: Mutex<Option<HashMap<&'static str, Instant>>> = Mutex::new(None);
/// Whether each lane is open. A wake knock sets them; each lane's own
/// idle timer clears its own.
static SHELL_AWAKE: AtomicBool = AtomicBool::new(true);
static CMD_AWAKE: AtomicBool = AtomicBool::new(true);
/// The client's token, read once at startup. Empty when the daemon runs
/// without one (--no-auth) or when the client finds no token file.
static CLIENT_TOKEN: Mutex<Vec<u8>> = Mutex::new(Vec::new());
/// The port the client knocks on when the lane is asleep.
static CLIENT_WAKE_PORT: AtomicU16 = AtomicU16::new(DEFAULT_WAKE_PORT);
/// The failed authentications per peer: how many, and until when. A client
/// that keeps guessing is put out for a while - without it, four
/// unauthenticated connections would hold every session slot of the lane
/// and the lane would stop serving anybody.
static FAILURES: Mutex<Option<HashMap<IpAddr, (u32, u64)>>> = Mutex::new(None);
/// The idle window, in seconds. The status line reports it.
static IDLE_SECS: AtomicU64 = AtomicU64::new(DEFAULT_IDLE_SECS);
/// How many wrong tokens a peer may spend before it is put out.
const MAX_FAILURES: u32 = 5;
/// How long a peer stays out.
const LOCKOUT_SECS: u64 = 300;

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

/// The TV's own netmask, from /proc/net/route.
///
/// The mask of the default route is the mask of the LAN the TV joined.
/// None when the file cannot be read - the caller falls back to the /16.
///
/// The default route's mask is not always the LAN's mask.  This TV's
/// table says
///
/// ```
/// wlan0  00000000  011FA8C0  ...  00000000   <- the default route, mask 0
/// wlan0  001FA8C0  00000000  ...  00FFFFFF   <- the LAN, mask /24
/// ```
///
/// so the default route's mask is 0.0.0.0, and a network of 0.0.0.0/0
/// would open the daemon's port to the whole internet.  When that
/// happens the mask of the LAN route is used instead.
fn lan_mask() -> Option<[u8; 4]> {
    let text = fs::read_to_string("/proc/net/route").ok()?;
    mask_from_route_table(&text)
}

/// An address out of the little endian hex the route table uses.
fn route_address(hex: &str) -> Option<[u8; 4]> {
    if hex.len() != 8 {
        return None;
    }
    let mut bytes = [0u8; 4];
    for i in 0..4 {
        match u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
            Ok(byte) => bytes[3 - i] = byte,
            Err(_) => return None,
        }
    }
    Some(bytes)
}

/// Is this address the network itself, rather than an address in it?
fn is_network(address: [u8; 4], mask: [u8; 4]) -> bool {
    for i in 0..4 {
        if address[i] & !mask[i] != 0 {
            return false;
        }
    }
    true
}

/// The mask, out of the text of /proc/net/route.
///
/// The LAN route is the one that points at a network rather than at a
/// single address: a /32 host route says nothing about the network the
/// TV is on, and taking its mask would refuse every peer but that one.
fn mask_from_route_table(text: &str) -> Option<[u8; 4]> {
    let mut default: Option<[u8; 4]> = None;
    let mut lan: Option<[u8; 4]> = None;
    let mut other: Option<[u8; 4]> = None;
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        let bytes = match route_address(fields[7]) {
            Some(bytes) => bytes,
            None => continue,
        };
        if fields[1] == "00000000" {
            // Destination 00000000 is the default route.
            if default.is_none() {
                default = Some(bytes);
            }
            continue;
        }
        let prefix = mask_prefix(bytes);
        // A /0 says nothing and a /32 is one address: neither is the
        // LAN's mask.
        if prefix == 0 || prefix == 32 {
            continue;
        }
        if other.is_none() {
            other = Some(bytes);
        }
        // A route to a network: the destination is the network itself.
        // The most specific one is the LAN.
        let destination = route_address(fields[1]);
        if destination.map(|d| is_network(d, bytes)).unwrap_or(false) {
            if lan.is_none() || prefix > mask_prefix(lan.unwrap()) {
                lan = Some(bytes);
            }
        }
    }
    match default {
        // A default route with a real mask is the LAN's mask.
        Some(mask) if mask_prefix(mask) > 0 => Some(mask),
        // A zero mask says nothing: the LAN route knows the mask.
        _ => lan.or(other),
    }
}


/// Are two addresses in the same subnet?
fn same_subnet(peer: [u8; 4], local: [u8; 4], mask: [u8; 4]) -> bool {
    for i in 0..4 {
        if (peer[i] & mask[i]) != (local[i] & mask[i]) {
            return false;
        }
    }
    true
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
            // The TV's own subnet, from the mask in /proc/net/route.  A
            // /16 is not "the home network" on a /24 - it is 65k
            // addresses wide, and it reaches into the guest VLANs.
            //
            // When the mask cannot be read the daemon cannot tell the
            // LAN from the rest, so it refuses: a root lane that fails
            // open is the hole this check exists to close.
            let p = peer.octets();
            let l = local.octets();
            match lan_mask() {
                Some(mask) => same_subnet(p, l, mask),
                None => {
                    eprintln!(
                        "vidaa-su: the TV's own network is unknown - refusing the peer {}",
                        peer
                    );
                    false
                }
            }
        }
        (std::net::IpAddr::V6(peer), std::net::IpAddr::V6(local)) => {
            peer.is_loopback() && local.is_loopback()
        }
        _ => false,
    }
}

/// Is this peer out of its lane for a while?
fn peer_locked(peer: IpAddr) -> bool {
    let mut guard = match FAILURES.lock() {
        Ok(guard) => guard,
        Err(_) => return false,
    };
    let map = match guard.as_mut() {
        Some(map) => map,
        None => return false,
    };
    match map.get(&peer) {
        Some((count, until)) => *count >= MAX_FAILURES && *until > now_secs(),
        None => false,
    }
}

/// Count a failed authentication. Five of them and the peer is out for a
/// while: the token is 256 bits, so this is not about guessing - it is
/// about a flood of connections taking the lane's slots.
fn note_failure(peer: IpAddr) {
    let mut guard = match FAILURES.lock() {
        Ok(guard) => guard,
        Err(_) => return,
    };
    let map = guard.get_or_insert_with(HashMap::new);
    if map.len() > 128 {
        map.clear();
    }
    let entry = map.entry(peer).or_insert((0, 0));
    entry.0 += 1;
    if entry.0 >= MAX_FAILURES {
        entry.1 = now_secs() + LOCKOUT_SECS;
    }
}

/// A client that proves it holds the token is back in good standing.
fn note_success(peer: IpAddr) {
    let mut guard = match FAILURES.lock() {
        Ok(guard) => guard,
        Err(_) => return,
    };
    if let Some(map) = guard.as_mut() {
        map.remove(&peer);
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

/// The never-touch rules, in the daemon: a path in this list is refused.
/// Returns the rule that matched.
///
/// The rules cover writes and reads alike.  A read of the raw eMMC or of
/// the OTA staging area is the same mistake as a write into it: the file
/// leaves the TV over the network, and neither the block device nor the
/// OTA lane is the daemon's to hand out.
fn refused_path(path: &str) -> Option<&'static str> {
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

/// The first symlink in the path, if there is one.
///
/// The never-touch rules are about paths, and a symlink is a path that
/// points somewhere else: /var/local/link -> /OAD/pkgs is a path into
/// the OTA lane wearing another name. The link may sit anywhere between
/// the root and the file, so every component is looked at - not just the
/// last one.
fn symlinked_component(path: &str) -> Option<String> {
    let mut prefix = String::new();
    for part in normalise(path).split('/') {
        if part.is_empty() {
            continue;
        }
        let candidate = if prefix.is_empty() {
            format!("/{}", part)
        } else {
            format!("{}/{}", prefix, part)
        };
        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            if meta.file_type().is_symlink() {
                return Some(candidate);
            }
        }
        prefix = candidate;
    }
    None
}

/// The path as the kernel would resolve it, followed by hand.
///
/// The rules are about paths, and a symlink is a path that points
/// somewhere else. The link is followed even when its target is not
/// there: /var/local/link -> /OAD/pkgs is a path into the OTA lane
/// whether or not that file exists today.
fn resolved_path(path: &str) -> String {
    let mut current = normalise(path);
    // A path does not have more links than this in practice, and the
    // loop stops either way.
    for _ in 0..8 {
        let mut prefix = String::new();
        let mut link: Option<(String, String)> = None;
        for part in current.split('/') {
            if part.is_empty() {
                continue;
            }
            let candidate = if prefix.is_empty() {
                format!("/{}", part)
            } else {
                format!("{}/{}", prefix, part)
            };
            match fs::symlink_metadata(&candidate) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    let target = match fs::read_link(&candidate) {
                        Ok(target) => target.to_string_lossy().into_owned(),
                        Err(_) => String::new(),
                    };
                    link = Some((candidate, target));
                    break;
                }
                _ => {}
            }
            prefix = candidate;
        }
        match link {
            Some((candidate, target)) => {
                let rest = current
                    .strip_prefix(&candidate)
                    .unwrap_or("")
                    .trim_start_matches('/')
                    .to_string();
                let base = if target.starts_with('/') {
                    target
                } else {
                    // A relative link is relative to the directory it is in.
                    match candidate.rfind('/') {
                        Some(at) => format!("{}/{}", &candidate[..at], target),
                        None => target,
                    }
                };
                current = normalise(&if rest.is_empty() {
                    base
                } else {
                    format!("{}/{}", base, rest)
                });
            }
            None => break,
        }
    }
    current
}

/// The fence for a read: the never-touch rules, on the path as it was
/// asked for and on the path the kernel resolves it to.
///
/// A read through a symlink is allowed - it reads a file, it changes
/// nothing - but the file it lands on is held to the same rules.
fn read_refused(path: &str) -> Option<String> {
    if let Some(rule) = refused_path(path) {
        return Some(rule.to_string());
    }
    // The path the kernel resolves to - and the link is followed even
    // when its target is not there: the path into the OTA lane is a
    // path into the OTA lane whether or not the file exists today.
    let resolved = resolved_path(path);
    if let Some(rule) = refused_path(&resolved) {
        return Some(rule.to_string());
    }
    None
}

/// The fence for a write.
///
/// The rules are checked twice: on the path as it was written, and on
/// the path the kernel would really use. A write through a symlink is
/// refused outright - the link can point anywhere, and the point of the
/// fence is that the daemon writes where the owner said and nowhere
/// else.
fn write_refused(path: &str) -> Option<String> {
    if let Some(rule) = refused_path(path) {
        return Some(rule.to_string());
    }
    if let Some(link) = symlinked_component(path) {
        return Some(format!("{} (a symlink)", link));
    }
    // The file itself, as the kernel resolves it: a symlink is already
    // refused above, so this is the real file.
    let resolved = resolved_path(path);
    if let Some(rule) = refused_path(&resolved) {
        return Some(rule.to_string());
    }
    // And the directory the write lands in.
    if let Some(parent) = Path::new(path).parent() {
        let resolved = resolved_path(&parent.to_string_lossy());
        if let Some(rule) = refused_path(&resolved) {
            return Some(rule.to_string());
        }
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
    token_file: String,
    no_auth: bool,
    idle_secs: u64,
    wake_port: u16,
    state_file: String,
    session_secs: u64,
    fw_chain: String,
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
            token_file: String::new(),
            no_auth: false,
            idle_secs: DEFAULT_IDLE_SECS,
            wake_port: DEFAULT_WAKE_PORT,
            state_file: DEFAULT_STATE_FILE.to_string(),
            session_secs: DEFAULT_SESSION_SECS,
            fw_chain: DEFAULT_FW_CHAIN.to_string(),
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
            "--token-file" => args.token_file = value(argv, &mut i, "--token-file")?,
            "--state-file" => args.state_file = value(argv, &mut i, "--state-file")?,
            "--fw-chain" => args.fw_chain = value(argv, &mut i, "--fw-chain")?,
            "--no-auth" => args.no_auth = true,
            "--idle-secs" => {
                let v = value(argv, &mut i, "--idle-secs")?;
                let secs = v
                    .parse::<u64>()
                    .map_err(|_| format!("bad idle window: {}", v))?;
                // Zero is not "no window": it is a window of nothing, and
                // the lane would sleep before it ever served anybody.
                if secs == 0 {
                    return Err("the idle window must be at least one second".to_string());
                }
                args.idle_secs = secs;
            }
            "--session-secs" => {
                let v = value(argv, &mut i, "--session-secs")?;
                let secs = v
                    .parse::<u64>()
                    .map_err(|_| format!("bad session limit: {}", v))?;
                if secs == 0 {
                    return Err("a session must be allowed at least one second".to_string());
                }
                args.session_secs = secs;
            }
            "--wake-port" => {
                let v = value(argv, &mut i, "--wake-port")?;
                args.wake_port = v
                    .parse::<u16>()
                    .map_err(|_| format!("bad wake port: {}", v))?;
            }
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
/// The binary that reboots the TV.
///
/// It is a variable, not a constant, so that the answer can be tested
/// without rebooting the machine the test runs on.  The daemon's
/// environment comes from the root-owned service script, so nobody else
/// can point it somewhere else.
fn reboot_binary() -> std::path::PathBuf {
    match std::env::var_os("VIDAA_SU_REBOOT") {
        Some(path) if !path.is_empty() => std::path::PathBuf::from(path),
        _ => std::path::PathBuf::from("/bin/reboot"),
    }
}

fn write_atomic(path: &str, bytes: &[u8], mode: Option<u32>) -> std::io::Result<()> {
    let target = Path::new(path);
    let parent = target.parent().unwrap_or(Path::new("/"));
    // Every component of the parent is checked, not only the last one:
    // the link may sit further up, and /var/local is world writable, so
    // an app user could aim the root daemon's write at the OTA lane or
    // the engine's own tree.
    if let Some(link) = symlinked_component(&parent.to_string_lossy()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is a symlink - refusing to write through it", link),
        ));
    }
    let seq = PUSH_SEQ.fetch_add(1, Ordering::SeqCst);
    // The temp file is created with create_new: a name that already
    // exists - a symlink planted by somebody else, because /var/local is
    // world writable - makes the create fail instead of writing through
    // the link.  The name carries the pid and a counter, so a name that
    // is taken is simply met with the next one.
    let mut attempt = 0usize;
    let mut temp = parent.join(format!(".alvidaa-push-{}-{}", std::process::id(), seq));
    let mut created = false;
    let written = (|| -> std::io::Result<()> {
        loop {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp)
            {
                Ok(mut file) => {
                    file.write_all(bytes)?;
                    // The bytes are on the disk before the name is put in
                    // place: a power cut between the write and the
                    // rename must not leave a half-written file under
                    // the name the daemon was asked to write.
                    file.sync_all()?;
                    created = true;
                    break;
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::AlreadyExists && attempt < 16 =>
                {
                    attempt += 1;
                    temp = parent.join(format!(
                        ".alvidaa-push-{}-{}-{}",
                        std::process::id(),
                        seq,
                        attempt
                    ));
                }
                Err(error) => return Err(error),
            }
        }
        if let Some(bits) = mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temp, fs::Permissions::from_mode(bits))?;
        }
        fs::rename(&temp, target)
    })();
    if written.is_err() && created {
        let _ = fs::remove_file(&temp);
    }
    written
}

// --- the token, the idle timer and the wake knock -------------------------

/// The seconds since the epoch - the clock the wake stamp is measured in.
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Note that a client did something on this lane: the idle timer counts
/// from here.
///
/// The lanes are counted separately. The command lane going idle must not
/// close a shell lane that is still busy - one lane's idleness is not
/// the other's.
fn touch(lane: Lane) {
    if let Ok(mut guard) = LANE_ACTIVITY.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        map.insert(lane.name(), Instant::now());
    }
}

/// How long this lane has been without a client.
fn idle_millis(lane: Lane) -> u64 {
    let now = Instant::now();
    let guard = match LANE_ACTIVITY.lock() {
        Ok(guard) => guard,
        Err(_) => return 0,
    };
    let map = match guard.as_ref() {
        Some(map) => map,
        None => return 0,
    };
    match map.get(lane.name()) {
        Some(at) => now.saturating_duration_since(*at).as_millis() as u64,
        None => 0,
    }
}

/// Is this lane open?
fn lane_awake(lane: Lane) -> bool {
    match lane {
        Lane::Shell => SHELL_AWAKE.load(Ordering::SeqCst),
        Lane::Command => CMD_AWAKE.load(Ordering::SeqCst),
    }
}

/// Open a lane, or let it go to sleep. The wake knock opens both.
fn set_lane_awake(lane: Lane, awake: bool) {
    match lane {
        Lane::Shell => SHELL_AWAKE.store(awake, Ordering::SeqCst),
        Lane::Command => CMD_AWAKE.store(awake, Ordering::SeqCst),
    }
}

/// The TV's own address on the LAN.
///
/// There is no address in the process to ask - the lanes bind 0.0.0.0 - so
/// the answer comes from the kernel: a connected UDP socket takes the
/// route the packets would take, and its local address is the TV's own.
fn lan_address() -> Option<std::net::IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:53").ok()?;
    socket.local_addr().ok().map(|addr| addr.ip())
}

/// The TV's own network, in CIDR form: the address and the mask of the
/// default route.
fn lan_network() -> Option<String> {
    let address = lan_address()?;
    let mask = lan_mask()?;
    let octets = match address {
        std::net::IpAddr::V4(v4) => v4.octets(),
        std::net::IpAddr::V6(_) => return None,
    };
    let mut network = [0u8; 4];
    for i in 0..4 {
        network[i] = octets[i] & mask[i];
    }
    Some(format!(
        "{}.{}.{}.{}/{}",
        network[0],
        network[1],
        network[2],
        network[3],
        mask_prefix(mask)
    ))
}

/// The number of bits in a mask.
fn mask_prefix(mask: [u8; 4]) -> u32 {
    let mut bits = 0;
    for byte in mask {
        for i in (0..8).rev() {
            if byte & (1 << i) != 0 {
                bits += 1;
            } else {
                return bits;
            }
        }
    }
    bits
}

/// Make sure one of this daemon's ports is reachable from the TV's
/// own network.
///
/// The TV's firewall chain ends in DROP, so a port with no rule is
/// unreachable.  The daemon runs as root, so it puts the rule in itself:
/// the same shape the TV's own hardening loop keeps for the two lanes.  A
/// missing iptables or a missing chain is not fatal - the lane works
/// either way, and only the rule would be missing.
fn ensure_rule(chain: &str, proto: &str, port: u16) {
    let network = match lan_network() {
        Some(network) => network,
        None => {
            eprintln!("vidaa-su: cannot work out the TV's own network - the {} port may be unreachable", proto);
            return;
        }
    };
    // A rule that is wider than the TV's own network - one with no
    // source at all, or one for 0.0.0.0/0 - opens the port to the whole
    // internet.  Those go before the narrow one goes in.
    drop_wider_rules(chain, proto, port, &network);
    for binary in ["/usr/local/bin/iptables", "iptables"] {
        let check = Command::new(binary)
            .args([
                "-C",
                chain,
                "-p",
                proto,
                "-s",
                &network,
                "--dport",
                &port.to_string(),
                "-j",
                "ACCEPT",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match check {
            Ok(status) if status.success() => return,
            Ok(_) => {
                let added = Command::new(binary)
                    .args([
                        "-I",
                        chain,
                        "1",
                        "-p",
                        proto,
                        "-s",
                        &network,
                        "--dport",
                        &port.to_string(),
                        "-j",
                        "ACCEPT",
                    ])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                match added {
                    Ok(status) if status.success() => {
                        eprintln!(
                            "vidaa-su: the {} port {} is open to {} in the firewall",
                            proto, port, network
                        );
                        return;
                    }
                    Ok(status) => {
                        eprintln!(
                            "vidaa-su: cannot open the {} port in the firewall (iptables {})",
                            proto, status
                        );
                        return;
                    }
                    Err(error) => {
                        eprintln!("vidaa-su: cannot run iptables: {}", error);
                        return;
                    }
                }
            }
            Err(error) => {
                eprintln!("vidaa-su: cannot run iptables: {}", error);
                return;
            }
        }
    }
}

/// The wake port: it has to be reachable, or the host cannot wake the
/// lane at all.
/// Delete the ACCEPT rules for this port that are wider than the
/// network the daemon wants: a rule with no source, or one left for
/// another subnet, is a hole the owner did not ask for.
fn drop_wider_rules(chain: &str, proto: &str, port: u16, network: &str) {
    for binary in ["/usr/local/bin/iptables", "iptables"] {
        let listing = Command::new(binary)
            .args(["-S", chain])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output();
        let listing = match listing {
            Ok(listing) if listing.status.success() => listing,
            _ => return,
        };
        let text = String::from_utf8_lossy(&listing.stdout).to_string();
        for line in text.lines() {
            if !line.contains(&format!("--dport {}", port)) {
                continue;
            }
            if !line.contains(&format!("-p {}", proto)) || !line.contains("-j ACCEPT") {
                continue;
            }
            // The rule we want is left alone.
            if line.contains(&format!("-s {}", network)) {
                continue;
            }
            let mut args: Vec<String> = line.split_whitespace().map(|part| part.to_string()).collect();
            if args.len() < 2 || args[0] != "-A" {
                continue;
            }
            args[0] = "-D".to_string();
            let _ = Command::new(binary)
                .args(&args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn ensure_wake_rule(chain: &str, port: u16) {
    ensure_rule(chain, "udp", port);
}

/// A lane's own port.  The TV's hardening loop takes the rule away while
/// the lane sleeps, and the daemon puts it back when it binds - so a
/// client that knocks and connects right away is never locked out by the
/// gap between the two.
fn ensure_lane_rule(chain: &str, port: u16) {
    ensure_rule(chain, "tcp", port);
}

/// Take a lane's rule away again: the lane has gone to sleep.
///
/// The rule and the listener go together.  A port that is open in the
/// firewall but has nothing behind it looks like a broken lane, and the
/// owner would rather see a refusal.
fn drop_lane_rule(chain: &str, port: u16) {
    for binary in ["/usr/local/bin/iptables", "iptables"] {
        let listing = Command::new(binary)
            .args(["-S", chain])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output();
        let listing = match listing {
            Ok(listing) if listing.status.success() => listing,
            _ => return,
        };
        let text = String::from_utf8_lossy(&listing.stdout).to_string();
        for line in text.lines() {
            if !line.contains(&format!("--dport {} ", port)) {
                continue;
            }
            if !line.contains("-p tcp") || !line.contains("-j ACCEPT") {
                continue;
            }
            let mut args: Vec<String> = line.split_whitespace().map(|part| part.to_string()).collect();
            if args.len() < 2 || args[0] != "-A" {
                continue;
            }
            args[0] = "-D".to_string();
            let _ = Command::new(binary)
                .args(&args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// Read the shared secret. The file holds it as hex; the bytes are the key.
fn load_token(path: &str) -> Result<Vec<u8>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("cannot read it ({})", e))?;
    let bytes = crypto::hex_decode(text.trim()).ok_or("it is not a hex string")?;
    if bytes.len() < 16 {
        return Err(format!(
            "it holds {} bytes - 16 or more are needed",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// Where the client finds the token. The flag wins, then the user's own
/// config directory, then the TV's copy for a client that runs on the TV.
fn client_token_path(explicit: &str) -> Option<String> {
    if !explicit.is_empty() {
        return Some(explicit.to_string());
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            let candidate = format!("{}/.config/vidaa-su/token", home);
            if Path::new(&candidate).exists() {
                return Some(candidate);
            }
        }
    }
    if Path::new(DEFAULT_TOKEN_FILE).exists() {
        return Some(DEFAULT_TOKEN_FILE.to_string());
    }
    None
}

/// The outcome of a handshake.
#[derive(PartialEq)]
enum Auth {
    /// The client proved it holds the token.
    Ok,
    /// The client answered, and the answer was wrong: a guess.
    Wrong,
    /// The client went away without answering.  A port check, a scanner
    /// or a probe is not a guess, and it must not be counted as one:
    /// five of them used to lock the owner's own host out of its lane.
    Silent,
}

/// The server's half of the handshake: a fresh nonce, and the check of the
/// client's answer.
///
/// The answer is HMAC-SHA256(token, "vidaa-su-v1 <nonce>"), so the secret
/// never crosses the wire, and a captured answer is worth nothing: the
/// nonce is fresh for every connection.
fn server_auth(stream: &mut TcpStream, token: &[u8]) -> Auth {
    let nonce = match crypto::random_bytes(16) {
        Some(bytes) => bytes,
        None => {
            eprintln!("vidaa-su: no entropy source - cannot authenticate a client");
            return Auth::Silent;
        }
    };
    let challenge = crypto::hex_encode(&nonce);
    if stream
        .write_all(format!("CHALLENGE {}\n", challenge).as_bytes())
        .is_err()
    {
        return Auth::Silent;
    }
    let _ = stream.flush();
    let answer = match read_line(stream, 256, Instant::now() + Duration::from_secs(10)) {
        Ok(line) => line,
        // The client hung up: it never guessed anything.
        Err(_) => return Auth::Silent,
    };
    let tag = match answer.trim().strip_prefix("AUTH ") {
        Some(tag) => tag.trim().to_string(),
        None => return Auth::Wrong,
    };
    let tag = match crypto::hex_decode(&tag) {
        Some(bytes) => bytes,
        None => return Auth::Wrong,
    };
    let expected =
        crypto::hmac_sha256(token, format!("{} {}", AUTH_CONTEXT, challenge).as_bytes());
    if !crypto::constant_time_eq(&tag, &expected) {
        return Auth::Wrong;
    }
    if stream.write_all(b"AUTHOK\n").is_err() {
        return Auth::Silent;
    }
    let _ = stream.flush();
    Auth::Ok
}

/// The client's half of the handshake.
fn client_auth(stream: &mut TcpStream, token: &[u8]) -> Result<(), String> {
    // A daemon that does not ask for a token - an old one, or a fake -
    // must not make the client wait for ever.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let line = read_line(stream, 256, Instant::now() + Duration::from_secs(10))
        .map_err(|e| format!("no challenge: {}", e))?;
    let _ = stream.set_read_timeout(None);
    let challenge = match line.trim().strip_prefix("CHALLENGE ") {
        Some(value) => value.trim().to_string(),
        None => return Err("the lane did not ask for a token".to_string()),
    };
    let expected =
        crypto::hmac_sha256(token, format!("{} {}", AUTH_CONTEXT, challenge).as_bytes());
    let answer = format!("AUTH {}\n", crypto::hex_encode(&expected));
    stream
        .write_all(answer.as_bytes())
        .map_err(|e| format!("cannot send the token answer: {}", e))?;
    let _ = stream.flush();
    let verdict = read_line(stream, 64, Instant::now() + Duration::from_secs(10))
        .map_err(|e| format!("no verdict: {}", e))?;
    // read_line bounds the read it does; the answer that comes after it
    // has no deadline of its own, so the socket goes back to waiting.
    let _ = stream.set_read_timeout(None);
    if verdict.trim() == "AUTHOK" {
        Ok(())
    } else {
        Err(format!("the lane refused the token: {}", verdict.trim()))
    }
}

/// Knock on the wake port: the lanes are asleep, and this is the one thing
/// that opens them again.
///
/// The knock is a challenge and an answer: the daemon hands out a fresh
/// nonce, and the answer is the token's HMAC over it.  Nothing about the
/// wall clock is involved, so a TV whose clock has not been set yet still
/// takes a knock - and the answer is worth nothing twice, because the
/// nonce is dropped the moment it is answered.
fn wake_knock(host: &str, port: u16, token: &[u8]) -> Result<(), String> {
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("cannot open a socket: {}", e))?;
    socket
        .connect((host, port))
        .map_err(|e| format!("cannot reach the wake port {}: {}", port, e))?;
    let _ = socket.set_read_timeout(Some(Duration::from_secs(3)));
    socket
        .send(b"WAKE-REQ\n")
        .map_err(|e| format!("cannot send the knock: {}", e))?;
    let mut buffer = [0u8; 512];
    let count = socket
        .recv(&mut buffer)
        .map_err(|e| format!("the wake port did not answer: {}", e))?;
    let text = String::from_utf8_lossy(&buffer[..count]).trim().to_string();
    let nonce = text
        .strip_prefix("WAKE-NONCE ")
        .map(|value| value.trim().to_string())
        .ok_or("the wake port did not hand out a challenge")?;
    let message = format!("{} {}", WAKE_CONTEXT, nonce);
    let mac = crypto::hmac_sha256(token, message.as_bytes());
    let payload = format!("WAKE {} {}\n", nonce, crypto::hex_encode(&mac));
    socket
        .send(payload.as_bytes())
        .map_err(|e| format!("cannot send the answer: {}", e))?;
    // The daemon says whether it took the answer.
    let count = socket
        .recv(&mut buffer)
        .map_err(|e| format!("the wake port did not answer: {}", e))?;
    let text = String::from_utf8_lossy(&buffer[..count]).trim().to_string();
    if text.starts_with("WAKE-OK") {
        Ok(())
    } else {
        Err(format!("the lane refused the knock: {}", text))
    }
}

/// Check a wake answer against the challenge it answers.
///
/// The challenge is the daemon's own, fresh for every knock, and it is
/// dropped the moment it is answered.  A captured answer is worth nothing
/// the second time, and a captured knock cannot be replayed at all.
///
/// There is no timestamp in here, and that is the point: the TV's clock
/// starts at the epoch and is set by the cloud minutes after the boot, so
/// a knock that carried a stamp would be refused for ever.
fn check_wake(
    text: &str,
    token: &[u8],
    peer: IpAddr,
    challenges: &mut HashMap<[u8; 16], (IpAddr, Instant)>,
) -> Result<(), String> {
    let rest = text.trim().strip_prefix("WAKE ").ok_or("not a knock")?;
    let mut parts = rest.splitn(2, ' ');
    let nonce_hex = parts.next().unwrap_or("").trim().to_string();
    let tag = parts.next().unwrap_or("").trim().to_string();
    let tag = crypto::hex_decode(&tag).ok_or("no tag")?;
    let nonce = crypto::hex_decode(&nonce_hex).ok_or("no challenge")?;
    if nonce.len() != 16 {
        return Err("no challenge".to_string());
    }
    let mut key = [0u8; 16];
    key.copy_from_slice(&nonce);
    // The challenge is taken out first: it is good for one answer only,
    // and a wrong answer burns it just the same.
    let (owner, at) = match challenges.remove(&key) {
        Some(entry) => entry,
        None => return Err("no such challenge".to_string()),
    };
    if owner != peer {
        return Err("the challenge names another address".to_string());
    }
    if at.elapsed() > Duration::from_secs(WAKE_CHALLENGE_SECS) {
        return Err("the challenge is too old".to_string());
    }
    let message = format!("{} {}", WAKE_CONTEXT, nonce_hex);
    let expected = crypto::hmac_sha256(token, message.as_bytes());
    if !crypto::constant_time_eq(&tag, &expected) {
        return Err("the tag does not match".to_string());
    }
    Ok(())
}

/// Tell the firewall what each lane is doing. The TV's own hardening
/// loop reads this file: while a lane says asleep, its port is not even
/// reachable.
///
/// One line per lane. The lanes sleep on their own, and a lane that is
/// busy keeps its port open even when the other one has gone to sleep.
fn write_state(path: &str) {
    if path.is_empty() {
        return;
    }
    let body = format!(
        "shell {} {}\ncommand {} {}\n",
        if lane_awake(Lane::Shell) { "awake" } else { "asleep" },
        now_secs(),
        if lane_awake(Lane::Command) { "awake" } else { "asleep" },
        now_secs()
    );
    if let Err(error) = write_atomic(path, body.as_bytes(), Some(0o600)) {
        eprintln!("vidaa-su: cannot write the state file {}: {}", path, error);
    }
}

/// Which lane a listener serves.
#[derive(Clone, Copy, PartialEq)]
enum Lane {
    Shell,
    Command,
}

fn lane_name(lane: Lane) -> &'static str {
    match lane {
        Lane::Shell => "shell",
        Lane::Command => "command",
    }
}

impl Lane {
    /// The lane's name, as the state file and the logs spell it.
    fn name(&self) -> &'static str {
        lane_name(*self)
    }
}

/// One lane, and the idle timer that closes it.
///
/// The listener is non-blocking, so the loop can look at the clock between
/// two connections. When the idle window closes the listener is dropped -
/// and dropping a TcpListener closes the socket, so the port is gone rather
/// than merely refusing. A knock sets the awake flag again and the lane
/// re-binds.
fn lane_loop(
    lane: Lane,
    listen: String,
    port: u16,
    shell: String,
    token: Vec<u8>,
    idle: Duration,
    session: Duration,
    state_file: String,
    chain: String,
    first: Option<TcpListener>,
) {
    let mut listener = first;
    // The lane owns its idle clock: it starts counting now, and the
    // window runs from the last client that used *this* lane.
    touch(lane);
    if let Some(bound) = listener.as_ref() {
        let _ = bound.set_nonblocking(true);
    }
    if listener.is_some() {
        // The listener was bound before the loop started - the daemon
        // binds at startup so a bad port is reported at once.  The rule
        // and the state file belong here too: the hardening loop reads
        // the state file, and a stale "asleep" in it would make the
        // loop take the rule away from a lane that is open.
        ensure_lane_rule(&chain, port);
        write_state(&state_file);
    }
    loop {
        if !lane_awake(lane) {
            // Asleep: the port must not exist, and the rule goes with
            // it.  Only this lane sleeps - the other one keeps serving,
            // because one lane's idleness is not the other's.
            if listener.take().is_some() {
                drop_lane_rule(&chain, port);
            }
            thread::sleep(Duration::from_millis(200));
            continue;
        }
        if listener.is_none() {
            match TcpListener::bind((listen.as_str(), port)) {
                Ok(bound) => {
                    let _ = bound.set_nonblocking(true);
                    eprintln!(
                        "vidaa-su: the {} lane is listening on {}:{}",
                        lane_name(lane),
                        listen,
                        port
                    );
                    listener = Some(bound);
                    // The rule is in place before the state file says the
                    // lane is awake: the hardening loop reads that file,
                    // and a client that knocks and connects right away
                    // must not be locked out by the gap.
                    ensure_lane_rule(&chain, port);
                    write_state(&state_file);
                }
                Err(error) => {
                    eprintln!(
                        "vidaa-su: cannot bind the {} lane on {}: {}",
                        lane_name(lane),
                        port,
                        error
                    );
                    thread::sleep(Duration::from_secs(2));
                }
            }
            continue;
        }
        // An open session counts as use: the port stays while somebody
        // works on it. A session cannot live for ever either - the shell
        // has its own life limit.
        let busy = match lane {
            Lane::Shell => SESSIONS.load(Ordering::SeqCst) > 0,
            Lane::Command => CMD_SESSIONS.load(Ordering::SeqCst) > 0,
        };
        if !busy && idle_millis(lane) >= idle.as_millis() as u64 {
            eprintln!(
                "vidaa-su: idle for {} s - the {} lane goes to sleep",
                idle.as_secs(),
                lane_name(lane)
            );
            set_lane_awake(lane, false);
            listener = None;
            // The rule goes before the state says asleep: the firewall
            // must not keep a port open that has nothing behind it.
            drop_lane_rule(&chain, port);
            write_state(&state_file);
            continue;
        }
        let accepted = match listener.as_ref().unwrap().accept() {
            Ok(pair) => Some(pair),
            Err(error) => {
                if error.kind() != std::io::ErrorKind::WouldBlock {
                    eprintln!("vidaa-su: accept failed: {}", error);
                    thread::sleep(ACCEPT_BACKOFF);
                }
                None
            }
        };
        match accepted {
            Some((stream, _)) => {
                if !peer_allowed(&stream) {
                    eprintln!(
                        "vidaa-su: refused a {} client outside the home network",
                        lane_name(lane)
                    );
                    continue;
                }
                // A peer that keeps guessing the token does not get to
                // hold the lane's slots.
                if let Ok(peer) = stream.peer_addr() {
                    if peer_locked(peer.ip()) {
                        eprintln!(
                            "vidaa-su: refused a {} client from {} - too many wrong tokens",
                            lane_name(lane),
                            peer.ip()
                        );
                        continue;
                    }
                }
                // The handshake happens BEFORE the session slot is
                // taken.  A client that connects and says nothing must
                // not be able to hold the lane's slots away from the
                // owner - four such connections used to lock the owner
                // out of its own command lane.
                let pending = match lane {
                    Lane::Shell => &PENDING_SHELL,
                    Lane::Command => &PENDING_CMD,
                };
                if pending.load(Ordering::SeqCst) >= MAX_PENDING {
                    eprintln!(
                        "vidaa-su: too many handshakes on the {} lane - refusing a client",
                        lane_name(lane)
                    );
                    continue;
                }
                pending.fetch_add(1, Ordering::SeqCst);
                let shell = shell.clone();
                let token = token.clone();
                let builder = thread::Builder::new().stack_size(SESSION_STACK);
                let spawned = builder.spawn(move || {
                    let mut stream = stream;
                    if handshake(&mut stream, &token, lane) != Auth::Ok {
                        pending.fetch_sub(1, Ordering::SeqCst);
                        return;
                    }
                    // The slot is taken now, with a client that has
                    // proved that it holds the token.
                    match lane {
                        Lane::Shell => {
                            while SESSIONS.load(Ordering::SeqCst) >= MAX_SESSIONS {
                                thread::sleep(Duration::from_millis(200));
                            }
                            SESSIONS.fetch_add(1, Ordering::SeqCst);
                            serve(stream, &shell, session);
                            SESSIONS.fetch_sub(1, Ordering::SeqCst);
                        }
                        Lane::Command => {
                            while CMD_SESSIONS.load(Ordering::SeqCst) >= MAX_CMD_SESSIONS {
                                thread::sleep(Duration::from_millis(200));
                            }
                            CMD_SESSIONS.fetch_add(1, Ordering::SeqCst);
                            handle_cmd(stream, &shell);
                            CMD_SESSIONS.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    pending.fetch_sub(1, Ordering::SeqCst);
                });
                if spawned.is_err() {
                    pending.fetch_sub(1, Ordering::SeqCst);
                }
            }
            None => thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// The wake port: one UDP socket that does one thing - it opens the lanes
/// again when it hears a knock that carries the token.
fn wake_loop(
    listen: String,
    port: u16,
    token: Vec<u8>,
    state_file: String,
    chain: String,
    lanes: Vec<(Lane, u16)>,
) {
    let socket = match UdpSocket::bind((listen.as_str(), port)) {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!("vidaa-su: cannot bind the wake port {}: {}", port, error);
            return;
        }
    };
    let _ = socket.set_nonblocking(true);
    eprintln!(
        "vidaa-su: the wake knock listens on {}:{} (token only)",
        listen,
        port
    );
    // The chain is rebuilt at boot; the rule goes in now and is checked
    // again every few seconds, so a rebuild cannot leave the lane
    // unreachable.
    ensure_wake_rule(&chain, port);
    let mut buffer = [0u8; 512];
    let mut checks: u32 = 0;
    // The challenges that are out there, and the address each one was
    // handed to. A challenge is good for one answer only.
    let mut challenges: HashMap<[u8; 16], (IpAddr, Instant)> = HashMap::new();
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((count, from)) => {
                let text = String::from_utf8_lossy(&buffer[..count]).trim().to_string();
                // The challenges nobody answered are dropped.
                challenges.retain(|_, (_, at)| at.elapsed() < Duration::from_secs(WAKE_CHALLENGE_SECS));
                if text.starts_with("WAKE-REQ") {
                    // A fresh challenge for this address.
                    let nonce = match crypto::random_bytes(16) {
                        Some(bytes) => bytes,
                        None => continue,
                    };
                    let mut key = [0u8; 16];
                    key.copy_from_slice(&nonce);
                    challenges.insert(key, (from.ip(), Instant::now()));
                    let reply = format!("WAKE-NONCE {}\n", crypto::hex_encode(&nonce));
                    let _ = socket.send_to(reply.as_bytes(), from);
                    continue;
                }
                if text.strip_prefix("WAKE ").is_none() {
                    eprintln!("vidaa-su: refused a wake knock from {}: not a knock", from.ip());
                    continue;
                }
                match check_wake(&text, &token, from.ip(), &mut challenges) {
                    Ok(()) => {
                        // The answer proves the sender holds the token, so a
                        // peer that was out for guessing is back in.
                        note_success(from.ip());
                        // Both lanes open again. The rule goes back before
                        // the state says awake: the client that knocked
                        // connects right away, and it must not be locked
                        // out by the gap.
                        for (lane, lane_port) in &lanes {
                            set_lane_awake(*lane, true);
                            touch(*lane);
                            ensure_lane_rule(&chain, *lane_port);
                        }
                        write_state(&state_file);
                        let _ = socket.send_to(b"WAKE-OK\n", from);
                        eprintln!("vidaa-su: woken by {}", from.ip());
                    }
                    Err(reason) => {
                        let _ = socket.send_to(format!("WAKE-ERR {}\n", reason).as_bytes(), from);
                        eprintln!("vidaa-su: refused a wake knock from {}: {}", from.ip(), reason);
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(200));
                checks += 1;
                if checks % 75 == 0 {
                    // The chain is rebuilt at boot, and the TV's own
                    // hardening loop touches the rules too. The daemon
                    // keeps its own rules in shape: the lanes that are
                    // awake keep theirs, the lanes that sleep lose them.
                    ensure_wake_rule(&chain, port);
                    for (lane, lane_port) in &lanes {
                        if lane_awake(*lane) {
                            ensure_lane_rule(&chain, *lane_port);
                        } else {
                            drop_lane_rule(&chain, *lane_port);
                        }
                    }
                }
            }
            Err(_) => thread::sleep(Duration::from_secs(1)),
        }
    }
}

/// One session: the socket becomes the shell's stdin/stdout/stderr.
/// The handshake, before the lane hands out a session.
///
/// The session slot is taken only after this succeeds.  A client that
/// connects and says nothing is not a guess and does not get to hold the
/// lane's slots - four of those used to lock the owner out of its own
/// command lane.
fn handshake(stream: &mut TcpStream, token: &[u8], lane: Lane) -> Auth {
    if token.is_empty() {
        touch(lane);
        return Auth::Ok;
    }
    let peer = stream.peer_addr().map(|a| a.ip()).ok();
    match server_auth(stream, token) {
        Auth::Ok => {
            if let Some(peer) = peer {
                note_success(peer);
            }
            // The client is in. That is the activity the idle timer counts.
            touch(lane);
            Auth::Ok
        }
        Auth::Wrong => {
            eprintln!(
                "vidaa-su: refused a {} client without a valid token",
                lane_name(lane)
            );
            if let Some(peer) = peer {
                note_failure(peer);
            }
            Auth::Wrong
        }
        Auth::Silent => {
            eprintln!(
                "vidaa-su: a {} client hung up during the handshake",
                lane_name(lane)
            );
            Auth::Silent
        }
    }
}

/// One session: the socket becomes the shell's stdin/stdout/stderr.
fn serve(stream: TcpStream, shell: &str, session: Duration) {
    // A prompt or a short command is a small write; send it at once instead
    // of waiting for Nagle to coalesce it.
    let _ = stream.set_nodelay(true);
    // The timeout has to go before the socket becomes the shell's own
    // file descriptor: a read timeout on the shell's stdin would make
    // the shell see EAGAIN where it expects a line.
    let _ = stream.set_read_timeout(None);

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

    // The session has a life limit. A root shell that is left open by
    // accident must not stay a root shell for the rest of the day, and a
    // session that is still wanted can simply be opened again.
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if started.elapsed() >= session {
                    eprintln!(
                        "vidaa-su: the shell session hit its {} s limit",
                        session.as_secs()
                    );
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(250));
            }
            Err(_) => break,
        }
    }
}

// --- the command lane -----------------------------------------------------

/// Read one line from the stream, without the newline. A line that is too
/// long is an error with a message, not a dropped connection: the client
/// deserves to know why.
/// The deadline is for the whole line, not for one read: the socket's
/// own read timeout is per read, so a client that sends one byte every
/// few minutes would keep the connection - and the session slot it
/// holds - for ever.
fn read_line(
    stream: &mut TcpStream,
    limit: usize,
    deadline: Instant,
) -> Result<String, String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        // The read itself is bounded by what is left of the deadline, so
        // a client that sends nothing cannot sit in the read for ever
        // either.
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("the request took too long".to_string());
        }
        let _ = stream.set_read_timeout(Some(remaining));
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

/// Read exactly <len> bytes, with a deadline for the whole payload.
///
/// The socket's own read timeout is per read, so a client that sends one
/// byte at a time would hold the lane's slot for ever. The deadline is
/// for the payload as a whole.
fn read_exact_until(
    stream: &mut TcpStream,
    len: usize,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let mut buffer = vec![0u8; len];
    let mut filled = 0usize;
    while filled < len {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("the payload took too long".to_string());
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut buffer[filled..]) {
            Ok(0) => return Err("the payload ended early".to_string()),
            Ok(count) => filled += count,
            Err(error) => return Err(format!("cannot read the payload: {}", error)),
        }
    }
    Ok(buffer)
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
    // Which binary is running: the fallback is the old, unauthenticated
    // lane, and the owner has to be able to see it.
    let binary = fs::read("/proc/self/cmdline")
        .map(|raw| {
            raw.split(|byte| *byte == 0)
                .filter(|part| !part.is_empty())
                .next()
                .map(|part| String::from_utf8_lossy(part).to_string())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    out.push_str(&format!("binary: {}\n", binary));
    // The lane's own state: whether the ports are open, and how long the
    // window is. "asleep" means the root lane is not reachable at all.
    out.push_str(&format!(
        "shell lane: {} (idle window {} s, {} s since the last client)\n",
        if lane_awake(Lane::Shell) { "awake" } else { "asleep" },
        IDLE_SECS.load(Ordering::SeqCst),
        idle_millis(Lane::Shell) / 1000
    ));
    out.push_str(&format!(
        "command lane: {} ({} s since the last client)\n",
        if lane_awake(Lane::Command) { "awake" } else { "asleep" },
        idle_millis(Lane::Command) / 1000
    ));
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
    // The request path is held to the same fence as any other write:
    // the never-touch rules, and no write through a symlink.
    if let Some(rule) = write_refused(LAUNCH_REQUEST) {
        return (
            format!(
                "refusing to write {} (never-touch rule {})\n",
                LAUNCH_REQUEST, rule
            ),
            1,
        );
    }
    if let Err(error) = write_atomic(LAUNCH_REQUEST, request.as_bytes(), Some(0o644)) {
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
    // The client has already proved that it holds the token: the
    // handshake happened before the lane handed out this session.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    // The whole request has to arrive inside the deadline: the read
    // timeout on the socket is per read, so a slow drip would hold the
    // slot for ever.
    let request = match read_line(&mut stream, 8192, Instant::now() + Duration::from_secs(300)) {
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
            let payload = match read_exact_until(
                &mut stream,
                size as usize,
                Instant::now() + Duration::from_secs(300),
            ) {
                Ok(payload) => payload,
                Err(message) => {
                    reply_err(&mut stream, &message);
                    return;
                }
            };
            let (text, code) = run_capture(shell, &command, Some(&payload));
            reply(&mut stream, code, text.as_bytes());
        }
        "PULL" => {
            // The never-touch rules apply to reads too: the OTA lane,
            // the raw eMMC and the factory-reset trigger are not the
            // daemon's to hand out either.
            if let Some(rule) = read_refused(&rest) {
                reply_err(
                    &mut stream,
                    &format!("refusing to read {} (never-touch rule {})", rest, rule),
                );
                return;
            }
            // The file as the kernel resolves it: that is the file that
            // is read, and the rules were just checked against it.
            let target = resolved_path(&rest);
            match fs::metadata(&target) {
            // Only a regular file is served.  A block device reports a
            // length of zero, so the size limit below would not apply to
            // it and `PULL /dev/mmcblk0` would read the raw eMMC into
            // memory until the TV died.
            Ok(meta) if !meta.file_type().is_file() => reply_err(
                &mut stream,
                &format!("{} is not a regular file - the daemon serves files only", rest),
            ),
            Ok(meta) if meta.len() > MAX_TRANSFER_BYTES => reply_err(
                &mut stream,
                &format!(
                    "{} is {} bytes, over the {} byte limit",
                    rest,
                    meta.len(),
                    MAX_TRANSFER_BYTES
                ),
            ),
            Ok(_) => match fs::read(&target) {
                Ok(bytes) => reply(&mut stream, 0, &bytes),
                Err(error) => reply_err(&mut stream, &format!("cannot read {}: {}", rest, error)),
            },
            Err(error) => reply_err(&mut stream, &format!("cannot read {}: {}", rest, error)),
            }
        }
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
            if let Some(rule) = write_refused(&path) {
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
            // The whole payload has to arrive inside the deadline: the
            // read timeout on the socket is per read, so a client that
            // drips the payload in would hold the slot for ever.
            let buffer = match read_exact_until(
                &mut stream,
                size as usize,
                Instant::now() + Duration::from_secs(300),
            ) {
                Ok(buffer) => buffer,
                Err(message) => {
                    reply_err(&mut stream, &message);
                    return;
                }
            };
            // A pushed script arrives without the exec bit unless the
            // client asks for it.  A mode that cannot be read is an
            // error, not a silence: the file would land with a mode
            // nobody asked for, and the client would never know.
            let bits = match mode.as_deref() {
                None => None,
                Some(text) => match u32::from_str_radix(text, 8) {
                    Ok(bits) => Some(bits & 0o7777),
                    Err(_) => {
                        reply_err(
                            &mut stream,
                            &format!("mode={} is not an octal mode", text),
                        );
                        return;
                    }
                },
            };
            match write_atomic(&path, &buffer, bits) {
                Ok(()) => reply(&mut stream, 0, format!("{}\n", buffer.len()).as_bytes()),
                Err(error) => reply_err(&mut stream, &format!("cannot write {}: {}", path, error)),
            }
        }
        "REBOOT" => {
            // The answer has to be true: a "rebooting" that never
            // reboots leaves the client waiting for a TV that is still
            // up.  The binary is checked before the answer is sent, so
            // a missing reboot is reported instead of swallowed.
            let reboot = reboot_binary();
            if !reboot.exists() {
                reply_err(
                    &mut stream,
                    &format!("there is no {} on this TV", reboot.display()),
                );
                return;
            }
            reply(&mut stream, 0, b"rebooting\n");
            let _ = Command::new(&reboot).spawn();
        }
        "LAUNCH" => {
            let (text, code) = launch_app(&rest);
            reply(&mut stream, code, text.as_bytes());
        }
        other => reply_err(&mut stream, &format!("unknown command: {}", other)),
    }
    let _ = stream.shutdown(Shutdown::Both);
}

// --- the client half ------------------------------------------------------

fn raw_connect(host: &str, port: u16) -> Result<TcpStream, String> {
    use std::net::ToSocketAddrs;
    let address = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {}: {}", host, e))?
        .next()
        .ok_or_else(|| format!("no address for {}", host))?;
    TcpStream::connect_timeout(&address, Duration::from_secs(10))
        .map_err(|e| format!("cannot connect to {}: {}", address, e))
}

/// Connect to the command lane and prove we hold the token.
///
/// When the daemon is asleep the port is not there at all, so a failed
/// connect is not an error yet: the client knocks on the wake port and
/// tries again. The knock carries the token's HMAC, so only the host that
/// holds the token can wake the lane.
fn cmd_connect(host: &str, port: u16) -> Result<TcpStream, String> {
    let token = match CLIENT_TOKEN.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => Vec::new(),
    };
    let mut first_error: Option<String> = None;
    for attempt in 0..21 {
        match raw_connect(host, port) {
            Ok(mut stream) => {
                if token.is_empty() {
                    return Ok(stream);
                }
                match client_auth(&mut stream, &token) {
                    Ok(()) => return Ok(stream),
                    Err(error) => {
                        // A token the lane refuses is an answer, not a
                        // hiccup: it is not worth knocking again.
                        if error.contains("refused the token") {
                            return Err(error);
                        }
                        // The lane may still be binding itself after a
                        // knock. Keep the first complaint and try again.
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                    }
                }
            }
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        if attempt == 0 {
            if token.is_empty() {
                break;
            }
            // The lane is asleep: the knock is what opens it.
            let wake_port = CLIENT_WAKE_PORT.load(Ordering::SeqCst);
            if let Err(error) = wake_knock(host, wake_port, &token) {
                return Err(format!(
                    "{} (and the wake knock failed: {})",
                    first_error.clone().unwrap_or_default(),
                    error
                ));
            }
        }
        thread::sleep(Duration::from_millis(500));
    }
    Err(format!(
        "{} - the lane stayed asleep after the wake knock",
        first_error.unwrap_or_else(|| "no answer".to_string())
    ))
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
        // The client needs the token: it is what proves to the daemon that
        // this host is the one allowed to drive the TV.
        let token_path = match client_token_path(&args.token_file) {
            Some(path) => path,
            None => {
                eprintln!(
                    "vidaa-su: no token file - put one at ~/.config/vidaa-su/token or pass --token-file"
                );
                std::process::exit(2);
            }
        };
        let token = match load_token(&token_path) {
            Ok(bytes) => bytes,
            Err(reason) => {
                eprintln!("vidaa-su: cannot use the token file {}: {}", token_path, reason);
                std::process::exit(2);
            }
        };
        if let Ok(mut guard) = CLIENT_TOKEN.lock() {
            *guard = token;
        }
        CLIENT_WAKE_PORT.store(args.wake_port, Ordering::SeqCst);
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

    // The token: the secret the client proves it holds. Without it the
    // lanes do not open at all - an unauthenticated root shell on the LAN
    // is the hole this closes.
    let token: Vec<u8> = if args.no_auth {
        eprintln!("vidaa-su: WARNING - running without a token (--no-auth)");
        Vec::new()
    } else {
        let path = if args.token_file.is_empty() {
            DEFAULT_TOKEN_FILE.to_string()
        } else {
            args.token_file.clone()
        };
        match load_token(&path) {
            Ok(bytes) => bytes,
            Err(reason) => {
                eprintln!("vidaa-su: cannot use the token file {}: {}", path, reason);
                std::process::exit(2);
            }
        }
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
    eprintln!(
        "vidaa-su: the lanes sleep after {} s without a client, the wake knock is on port {}",
        args.idle_secs, args.wake_port
    );

    // The pidfile is written only now: a daemon that cannot bind must not
    // leave its pid behind, or the health check would believe in a daemon
    // that never started.
    if let Some(path) = &args.pidfile {
        // 0600: the pidfile names the root daemon, and nothing else on the
        // box has any business reading it.
        if let Err(error) = write_atomic(path, format!("{}\n", std::process::id()).as_bytes(), Some(0o600)) {
            eprintln!("vidaa-su: cannot write pidfile {}: {}", path, error);
            std::process::exit(2);
        }
    }

    // The command lane is a second listener: the shell lane stays exactly as
    // it was, and the adb-shaped half never pays for the shell's echo.
    let cmd_listener = match TcpListener::bind((args.listen.as_str(), args.cmd_port)) {
        Ok(cmd_listener) => Some(cmd_listener),
        Err(error) => {
            eprintln!(
                "vidaa-su: command lane not available on {}: {}",
                args.cmd_port, error
            );
            None
        }
    };

    // Both lanes run in their own thread and share one awake flag and one
    // last-activity clock: the idle timer closes the pair, and the wake
    // knock opens it again.
    let idle = Duration::from_secs(args.idle_secs);
    IDLE_SECS.store(args.idle_secs, Ordering::SeqCst);
    let session = Duration::from_secs(args.session_secs);
    let state_file = args.state_file.clone();
    // Both lanes start awake, and both start their idle window now.
    touch(Lane::Shell);
    touch(Lane::Command);

    for (lane, port, first) in [
        (Lane::Shell, args.port, Some(listener)),
        (Lane::Command, args.cmd_port, cmd_listener),
    ] {
        let listen = args.listen.clone();
        let shell = args.shell.clone();
        let token = token.clone();
        let state_file = state_file.clone();
        let chain = args.fw_chain.clone();
        let builder = thread::Builder::new().stack_size(SESSION_STACK);
        let spawned = builder.spawn(move || {
            lane_loop(lane, listen, port, shell, token, idle, session, state_file, chain, first);
        });
        if spawned.is_err() {
            eprintln!("vidaa-su: cannot start the {} lane thread", lane_name(lane));
            std::process::exit(2);
        }
    }

    // The wake port: the one thing that is always listening.
    {
        let listen = args.listen.clone();
        let token = token.clone();
        let state_file = state_file.clone();
        let chain = args.fw_chain.clone();
        let wake_port = args.wake_port;
        // The knock opens both lanes, and the daemon keeps their rules
        // in shape while they are open.
        let lanes = vec![(Lane::Shell, args.port), (Lane::Command, args.cmd_port)];
        let builder = thread::Builder::new().stack_size(SESSION_STACK);
        let _ = builder.spawn(move || {
            wake_loop(listen, wake_port, token, state_file, chain, lanes);
        });
    }

    // The daemon's own thread has nothing to do but stay alive: the lanes
    // are in their own threads and the pidfile is already written.
    loop {
        thread::sleep(Duration::from_secs(3600));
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
    fn the_zero_mask_of_the_default_route_is_not_the_lan_mask() {
        // This TV's own route table.  The default route carries a zero
        // mask, so a network of 0.0.0.0/0 would open the daemon's port
        // to the whole internet - and would let any peer past the
        // subnet check.
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                     wlan0\t00000000\t011FA8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
                     wlan0\t001FA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n";
        let mask = mask_from_route_table(table).expect("no mask");
        assert_eq!(mask, [255, 255, 255, 0]);
        assert_eq!(mask_prefix(mask), 24);
        // A default route with a real mask is the LAN's mask.
        let other = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n\
                     wlan0\t00000000\t011FA8C0\t0003\t0\t0\t0\t00FFFFFF\n";
        assert_eq!(mask_from_route_table(other), Some([255, 255, 255, 0]));
    }

    #[test]
    fn the_peer_check_is_the_tv_own_subnet_and_not_a_guess() {
        // The /24 the TV joined: a peer on it is in, a neighbour one
        // step up is not, and the /16 the old check used is not enough.
        let mask = [255u8, 255, 255, 0];
        assert!(same_subnet([192, 168, 31, 10], [192, 168, 31, 107], mask));
        assert!(!same_subnet([192, 168, 32, 10], [192, 168, 31, 107], mask));
        assert!(!same_subnet([192, 168, 0, 10], [192, 168, 31, 107], mask));
        assert!(!same_subnet([10, 0, 0, 1], [192, 168, 31, 107], mask));
        // On a wider network the mask decides, and the old /16 test
        // would have refused a peer that is actually on the same LAN.
        let wide = [255u8, 0, 0, 0];
        assert!(same_subnet([10, 1, 2, 3], [10, 99, 1, 1], wide));
    }

    #[test]
    fn refuses_the_never_touch_paths() {
        assert_eq!(refused_path("/dev/mmcblk0p41"), Some("/dev/mmcblk*"));
        assert_eq!(refused_path("/OAD/pkgs/download/pkg.ipk"), Some("/OAD"));
        assert_eq!(
            refused_path("/var/local/alvidaa/../../../OAD/x"),
            Some("/OAD")
        );
        assert_eq!(
            refused_path("/APPS/channelA/hisenseUI/index.html"),
            Some("/APPS/channelA/hisenseUI")
        );
        // The launcher's own paths stay writable.
        assert!(refused_path("/var/local/alvidaa/config.json").is_none());
        assert!(refused_path(
            "/APPS/channelA/operation-ui/apps/launcher/js/app.js"
        )
        .is_none());
    }

    #[test]
    fn refuses_to_read_the_never_touch_paths() {
        // The same rules for a read: the raw eMMC and the OTA lane are not
        // the daemon's to hand out either, and a read of a block device
        // has no size limit to stop it.
        assert_eq!(refused_path("/dev/mmcblk0"), Some("/dev/mmcblk*"));
        assert_eq!(refused_path("/OAD/pkgs/download/pkg.ipk"), Some("/OAD"));
        assert_eq!(
            refused_path("/var/local/../../dev/mmcblk0p41"),
            Some("/dev/mmcblk*")
        );
    }

    /// The reply head, as it comes off the wire: an error reply is
    /// "ERR <message>", which the framed reader above cannot carry.
    fn raw_head(port: u16, request: &str) -> String {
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
        String::from_utf8_lossy(&line).trim().to_string()
    }

    #[test]
    fn a_pull_of_a_block_device_is_refused() {
        // The daemon serves regular files only.  A block device reports a
        // length of zero, so the size limit would not have stopped it and
        // the raw eMMC would have been read into memory.
        let port = match start_lane() {
            Some(port) => port,
            None => return,
        };
        let head = raw_head(port, "PULL /dev/mmcblk0");
        assert!(
            head.starts_with("ERR") && head.contains("never-touch"),
            "the block device was served: {}",
            head
        );
        let head = raw_head(port, "PULL /tmp");
        assert!(
            head.starts_with("ERR") && head.contains("not a regular file"),
            "a directory was served: {}",
            head
        );
    }

    #[test]
    fn a_push_does_not_write_through_a_planted_symlink() {
        // The temp file is created with create_new, so a name that is
        // already taken - a symlink to somebody else's file - makes the
        // write fail instead of going through the link.
        let dir = std::env::temp_dir().join(format!("vidaa-su-symlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let victim = dir.join("victim");
        fs::write(&victim, b"untouched").expect("victim");
        for seq in 0..8usize {
            let base = format!(".alvidaa-push-{}-{}", std::process::id(), seq);
            for k in 0..=16usize {
                let name = if k == 0 {
                    base.clone()
                } else {
                    format!("{}-{}", base, k)
                };
                let _ = std::os::unix::fs::symlink(&victim, dir.join(name));
            }
        }
        let target = dir.join("target");
        let result = write_atomic(&target.to_string_lossy(), b"payload", None);
        assert!(result.is_err(), "the push wrote through a planted symlink");
        assert_eq!(fs::read(&victim).expect("victim"), b"untouched");
        let _ = fs::remove_dir_all(&dir);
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
    fn a_push_with_a_mode_that_cannot_be_read_is_refused() {
        // A mode that cannot be parsed used to be ignored: the file
        // landed with a mode nobody asked for and the client never
        // heard about it.
        let port = match start_lane() {
            Some(port) => port,
            None => return,
        };
        let path = format!("/tmp/vidaa-su-mode-{}.bin", std::process::id());
        let _ = fs::remove_file(&path);
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream
            .write_all(format!("PUSH {} 5 mode=999\n", path).as_bytes())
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
        // The answer comes back on this connection.
        let mut answer = String::new();
        stream.read_to_string(&mut answer).expect("answer");
        assert!(
            answer.starts_with("ERR"),
            "the push with the bad mode must be refused: {}",
            answer
        );
        assert!(
            answer.contains("mode"),
            "the answer must say what was wrong: {}",
            answer
        );
        assert!(
            !Path::new(&path).exists(),
            "the file landed even though the mode was refused"
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_reboot_that_cannot_happen_is_reported() {
        // The answer must not be a "rebooting" that never reboots.
        let port = match start_lane() {
            Some(port) => port,
            None => return,
        };
        std::env::set_var("VIDAA_SU_REBOOT", "/nonexistent/reboot");
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream.write_all(b"REBOOT\n").expect("send");
        let mut answer = String::new();
        stream.read_to_string(&mut answer).expect("answer");
        assert!(
            answer.starts_with("ERR"),
            "a reboot that cannot happen must be refused: {}",
            answer
        );
        assert!(
            answer.contains("/nonexistent/reboot"),
            "the answer must name the binary that is missing: {}",
            answer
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

    // --- the token, the idle timer and the wake knock ------------------------

    /// The token the tests share.
    fn test_token() -> Vec<u8> {
        crypto::hex_decode("00112233445566778899aabbccddeeff").expect("hex")
    }

    #[test]
    fn the_defaults_are_a_quarter_of_an_hour_and_a_closed_lane() {
        let a = parse_args(&argv(&["vidaa-su"])).unwrap().unwrap();
        assert_eq!(a.idle_secs, 900);
        assert_eq!(a.wake_port, 2325);
        assert_eq!(a.session_secs, 1800);
        assert!(!a.no_auth);
        assert!(a.token_file.is_empty());
    }

    #[test]
    fn the_token_file_must_be_hex_and_long_enough() {
        let path = format!("/tmp/vidaa-su-token-{}.txt", std::process::id());
        fs::write(&path, "not hex\n").expect("write");
        assert!(load_token(&path).is_err());
        fs::write(&path, "0011\n").expect("write");
        assert!(load_token(&path).is_err());
        fs::write(&path, "00112233445566778899aabbccddeeff\n").expect("write");
        assert_eq!(load_token(&path).expect("token").len(), 16);
        let _ = fs::remove_file(&path);
    }

    /// A fresh challenge, and the map that holds it.
    fn challenge(peer: IpAddr) -> (String, HashMap<[u8; 16], (IpAddr, Instant)>) {
        let mut challenges: HashMap<[u8; 16], (IpAddr, Instant)> = HashMap::new();
        let nonce = crypto::random_bytes(16).expect("entropy");
        let mut key = [0u8; 16];
        key.copy_from_slice(&nonce);
        challenges.insert(key, (peer, Instant::now()));
        (crypto::hex_encode(&nonce), challenges)
    }

    /// The answer to a challenge: the token's HMAC over the nonce.
    fn answer(token: &[u8], nonce: &str) -> String {
        let message = format!("{} {}", WAKE_CONTEXT, nonce);
        let mac = crypto::hmac_sha256(token, message.as_bytes());
        format!("WAKE {} {}", nonce, crypto::hex_encode(&mac))
    }

    #[test]
    fn a_knock_needs_the_token_and_the_challenge() {
        let token = test_token();
        let peer: IpAddr = "192.168.31.5".parse().expect("address");
        let (nonce, mut challenges) = challenge(peer);
        let good = answer(&token, &nonce);
        assert!(check_wake(&good, &token, peer, &mut challenges).is_ok());
    }

    #[test]
    fn a_knock_cannot_be_replayed() {
        // The challenge is good for one answer. A captured knock that is
        // sent again opens nothing.
        let token = test_token();
        let peer: IpAddr = "192.168.31.5".parse().expect("address");
        let (nonce, mut challenges) = challenge(peer);
        let good = answer(&token, &nonce);
        assert!(check_wake(&good, &token, peer, &mut challenges).is_ok());
        // The very same answer, a second time.
        assert!(check_wake(&good, &token, peer, &mut challenges).is_err());
    }

    #[test]
    fn a_knock_with_the_wrong_token_is_refused() {
        let token = test_token();
        let other = crypto::hex_decode("ffeeddccbbaa99887766554433221100").expect("hex");
        let peer: IpAddr = "192.168.31.5".parse().expect("address");
        let (nonce, mut challenges) = challenge(peer);
        let good = answer(&other, &nonce);
        assert!(check_wake(&good, &token, peer, &mut challenges).is_err());
    }

    #[test]
    fn a_knock_from_another_address_is_refused() {
        // The challenge belongs to the address it was handed to: it
        // cannot be carried to the daemon by somebody else.
        let token = test_token();
        let peer: IpAddr = "192.168.31.5".parse().expect("address");
        let (nonce, mut challenges) = challenge(peer);
        let good = answer(&token, &nonce);
        let other: IpAddr = "192.168.31.6".parse().expect("address");
        assert!(check_wake(&good, &token, other, &mut challenges).is_err());
    }

    #[test]
    fn a_knock_does_not_need_the_clock() {
        // The TV's clock starts at the epoch and the cloud sets it
        // minutes after the boot, so a knock that carried a timestamp
        // would be refused for ever. The challenge is the daemon's own
        // and there is no time in the answer at all.
        let token = test_token();
        let nonce = "00112233445566778899aabbccddeeff";
        let payload = answer(&token, nonce);
        let fields: Vec<&str> = payload.split_whitespace().collect();
        assert_eq!(fields.len(), 3, "unexpected payload: {}", payload);
        assert_eq!(fields[1], nonce);
    }

    #[test]
    fn the_handshake_refuses_a_client_without_the_token() {
        use std::net::TcpListener as Listener;
        let token = test_token();
        let wrong = crypto::hex_decode("ffeeddccbbaa99887766554433221100").expect("hex");
        for (offered, expected) in [(&token, true), (&wrong, false)] {
            let listener = match Listener::bind("127.0.0.1:0") {
                Ok(listener) => listener,
                Err(_) => return,
            };
            let port = listener.local_addr().expect("addr").port();
            let secret = token.clone();
            thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    if server_auth(&mut stream, &secret) == Auth::Ok {
                        let _ = stream.write_all(b"AUTHOK\n");
                    } else {
                        let _ = stream.write_all(b"ERR no token\n");
                    }
                }
            });
            let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
            let answer = client_auth(&mut stream, offered);
            assert_eq!(answer.is_ok(), expected, "unexpected verdict: {:?}", answer);
        }
    }

    // --- the lanes: slots, sleep and the symlink fence --------------------

    /// A free TCP port on the loopback.
    fn free_port() -> u16 {
        match std::net::TcpListener::bind("127.0.0.1:0") {
            Ok(listener) => listener.local_addr().map(|a| a.port()).unwrap_or(0),
            Err(_) => 0,
        }
    }

    /// Is something listening on this port?
    fn port_open(port: u16) -> bool {
        TcpStream::connect(("127.0.0.1", port)).is_ok()
    }

    /// Start a lane on a free port, with a short idle window.
    fn start_test_lane(lane: Lane, idle: Duration) -> Option<u16> {
        let port = free_port();
        if port == 0 {
            return None;
        }
        let token = test_token();
        let state = format!(
            "/tmp/vidaa-su-test-state-{}-{}.txt",
            std::process::id(),
            lane.name()
        );
        // The peer check is the LAN's own; the test is on the loopback.
        ALLOW_ANY.store(true, Ordering::SeqCst);
        thread::spawn(move || {
            lane_loop(
                lane,
                "127.0.0.1".to_string(),
                port,
                "/bin/sh".to_string(),
                token,
                idle,
                Duration::from_secs(60),
                state,
                "VIDAA_SU_NO_SUCH_CHAIN".to_string(),
                None,
            );
        });
        for _ in 0..50 {
            if port_open(port) {
                return Some(port);
            }
            thread::sleep(Duration::from_millis(100));
        }
        None
    }

    #[test]
    fn a_silent_client_cannot_hold_the_lane() {
        // Four clients that connect and say nothing must not be able to
        // take the command lane's slots away from the owner. The slot
        // is taken after the handshake, so these four hold a pending
        // handshake each and nothing more - and the owner's own client
        // still gets in.
        let port = match start_test_lane(Lane::Command, Duration::from_secs(900)) {
            Some(port) => port,
            None => return,
        };
        let token = test_token();
        let mut silent = Vec::new();
        for _ in 0..4 {
            if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)) {
                silent.push(stream);
            }
        }
        thread::sleep(Duration::from_millis(300));
        let mut stream = match TcpStream::connect(("127.0.0.1", port)) {
            Ok(stream) => stream,
            Err(_) => panic!("the lane refused the owner"),
        };
        assert!(
            client_auth(&mut stream, &token).is_ok(),
            "the owner was locked out of its own lane"
        );
        let _ = silent;
    }

    #[test]
    fn one_lane_going_idle_does_not_close_the_other() {
        // The lanes sleep on their own: the shell lane falling asleep
        // must not close a command lane that is still in use.
        let shell_port = match start_test_lane(Lane::Shell, Duration::from_secs(1)) {
            Some(port) => port,
            None => return,
        };
        let cmd_port = match start_test_lane(Lane::Command, Duration::from_secs(1)) {
            Some(port) => port,
            None => return,
        };
        // Keep the command lane in use.
        let keeper = thread::spawn(|| {
            for _ in 0..30 {
                touch(Lane::Command);
                thread::sleep(Duration::from_millis(200));
            }
        });
        thread::sleep(Duration::from_millis(2500));
        assert!(!port_open(shell_port), "the shell lane did not go to sleep");
        assert!(
            port_open(cmd_port),
            "the command lane was closed by the shell lane's idleness"
        );
        drop(keeper);
    }

    #[test]
    fn the_state_file_says_what_each_lane_is_doing() {
        // One line per lane: the lanes sleep on their own, and the
        // firewall has to know about each of them.
        let path = format!("/tmp/vidaa-su-state-test-{}.txt", std::process::id());
        write_state(&path);
        let text = fs::read_to_string(&path).expect("state");
        assert_eq!(text.lines().count(), 2, "unexpected state file: {}", text);
        assert!(text.contains("shell "), "unexpected state file: {}", text);
        assert!(text.contains("command "), "unexpected state file: {}", text);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_read_through_a_symlink_is_held_to_the_rules() {
        // A symlink is a path that points somewhere else, and the rules
        // are about paths: /var/local/link -> /OAD/pkgs is a path into
        // the OTA lane wearing another name.
        let dir = std::env::temp_dir().join(format!("vidaa-su-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let link = dir.join("link");
        std::os::unix::fs::symlink("/OAD/pkgs/download/pkg.ipk", &link).expect("symlink");
        let path = link.to_string_lossy().to_string();
        assert!(
            read_refused(&path).is_some(),
            "a symlink into the OTA lane was served"
        );
        // The path the kernel resolves to is the one the rules see.
        assert_eq!(resolved_path(&path), "/OAD/pkgs/download/pkg.ipk");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_push_through_an_intermediate_symlink_is_refused() {
        // The link is not the last component: it sits between the root
        // and the file, and a write through it lands in the guarded
        // tree all the same.
        let dir = std::env::temp_dir().join(format!("vidaa-su-deep-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let guarded = dir.join("guarded");
        fs::create_dir_all(guarded.join("sub")).expect("dir");
        let link = dir.join("link");
        std::os::unix::fs::symlink(&guarded, &link).expect("symlink");
        let victim = link.join("sub").join("victim.txt");
        let path = victim.to_string_lossy().to_string();
        assert!(
            write_refused(&path).is_some(),
            "a write through an intermediate symlink was allowed"
        );
        let result = write_atomic(&path, b"PWNED", None);
        assert!(result.is_err(), "the write went through the symlink");
        assert!(!guarded.join("sub").join("victim.txt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_idle_window_must_not_be_zero() {
        // Zero is not "no window": it is a window of nothing, and the
        // lane would sleep before it ever served anybody.
        assert!(parse_args(&argv(&["vidaa-su", "--idle-secs", "0"])).is_err());
        assert!(parse_args(&argv(&["vidaa-su", "--session-secs", "0"])).is_err());
        assert!(parse_args(&argv(&["vidaa-su", "--idle-secs", "60"])).is_ok());
    }

    #[test]
    fn a_host_route_is_not_the_lan_mask() {
        // A /32 route is one address. Taking its mask would refuse
        // every peer but that one.
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n\
                     wlan0\t00000000\t011FA8C0\t0003\t0\t0\t0\t00000000\n\
                     wlan0\t0000000A\t00000000\t0001\t0\t0\t0\tFFFFFFFF\n\
                     wlan0\t001FA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\n";
        let mask = mask_from_route_table(table).expect("no mask");
        assert_eq!(mask, [255, 255, 255, 0]);
        assert_eq!(mask_prefix(mask), 24);
    }
}
