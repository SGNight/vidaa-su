# vidaa-su

A root lane for a VIDAA TV that has **neither SSH nor adb** - one static
binary that is both the daemon and the client that drives it.

Launched as uid 0 at boot, it opens a root shell on port 2323 and a
fast command lane on port 2324. Run on a host with `--host`, the same file
runs a command on the TV, pulls and pushes files, reboots it and launches
apps.

The measurements, the traps and the reasoning behind this lane are in the
[alvidaa](https://github.com/SGNight/alvidaa) project, under
`docs/models/55M650ME/V0000.09.09C.P0930/`. Its sibling project is
[vidaa-adblocker](https://github.com/SGNight/vidaa-adblocker), the DNS filter
that runs on the same TV.

## Features

- **One static binary** - `std` only, cross-compiled to
  `armv7-unknown-linux-musleabihf`; 600 KB on the TV, nothing to install
  beside it.
- **Two lanes** - a plain root shell (2323) and a command lane (2324) whose
  output is exactly what the command printed.
- **The lanes sleep** - after 15 idle minutes the daemon closes a port:
  the listener is dropped, so the port is *gone*, not merely refusing. The
  two lanes sleep on their own: the command lane going idle does not close
  a shell lane that is still busy. The host knocks on the wake port (2325,
  UDP) and the lanes open again for another 15 minutes. The rest of the
  day, the TV has no root lane listening at all.
- **The knock is a challenge** - the daemon hands out a fresh nonce and the
  host answers with HMAC-SHA256 over it. Nothing in the answer is a
  timestamp: the TV's clock starts at the epoch and the cloud sets it
  minutes after the boot, so a knock that carried a stamp was refused for
  ever. The nonce is good for one answer only, so a captured knock cannot
  be replayed.
- **A token, not a password** - every client proves it holds the secret
  before it gets anything: the daemon sends a fresh nonce and the client
  answers with HMAC-SHA256 over it. The secret never crosses the wire, and
  a captured answer is worth nothing because the nonce is new every time.
  Five wrong answers and the peer is out for five minutes - a client that
  simply hangs up is not a guess and is not counted as one, so a port
  check can never lock the owner's own host out of its lane.
- **The slot is taken after the handshake** - a client that connects and
  says nothing holds a handshake, not a session. Four silent connections
  used to take every slot of the command lane, and the owner was locked
  out of its own lane.
- **Raw file transfer** - `PUSH` and `PULL` move bytes with no base64, no
  shell and no echo.  A push lands on a temp file and is renamed over the
  target, so a push that dies half way leaves the old file, not a broken
  one.  The temp file is created with `create_new`, so a symlink planted at
  that name (which `/var/local` allows) is refused, not written through.
- **LAN-scoped by the daemon** - it serves the TV's own home network and
  refuses anything else. The subnet comes from the TV's own mask
  (`/proc/net/route`), not from a guess: the old /16 rule was 65k
  addresses wide. The mask of the *default* route is not always the
  LAN's mask - this TV's table carries a zero mask there - so the route
  to the LAN is used when the default route says nothing. A mask of zero
  would have made the network 0.0.0.0/0: every peer in, and the port
  open to the internet.
- **Bounded** - 8 shell sessions, 4 command sessions, 64 MB per transfer, a
  120 s exec timeout, an 8 MB output cap, and a 30 minute life limit on a
  root shell session.
- **Never-touch paths** - `PUSH` and `PULL` refuse `/OAD`, the read-only
  system partitions, the raw eMMC, the factory-reset trigger and the OTA
  marker. A match is a refusal, never a warning. Only regular files are
  served: a block device reports a length of zero, so the size limit would
  not have stopped a read of the raw eMMC. The rules are checked against
  the path the kernel resolves to, so a symlink cannot smuggle a guarded
  file past them, and a write through a symlink is refused at any depth.
- **A clean exit** - the pidfile is removed on `SIGTERM`/`SIGINT`, and a
  second daemon refuses to start while the first is alive.
- **A state file the supervisor can trust** - one line per lane
  (`shell awake <secs>`, `command asleep <secs>`), written as soon as the
  lane binds and again when it goes to sleep. The supervisor reads it to
  decide whether the ports should be reachable, so it has to be right
  from the first second - a stale `asleep` in it would make the
  supervisor take the firewall rule away from a lane that is open, and
  one flag for both lanes would take a busy lane's rule away with the
  other lane's idleness.

## Install

The daemon is **one static file, one token and one boot entry**.  Nothing
else goes on the TV, and nothing else is needed from another project.

### 1. Build it

```sh
./scripts/build.sh        # target/armv7-unknown-linux-musleabihf/release/vidaa-su
cargo test                # 47 tests (44 unit + 3 integration)
```

### 2. Put it on the TV

The TV has no SSH and no adb.  Two ways in, both already proven on a
55M650ME:

- **the file bridge** in the stock TV Browser -
  `HiUtils_createRequest("fileWrite", {path: "../var/local/vidaa-su",
  mode: 6, writedata: "<file>"})` - writes a file under `/var/local`.  It
  carries **text**, not bytes.
- **a raw-byte path** for the binary itself: the reverse channel, or the
  `PUSH` of a running `vidaa-su` (which moves bytes with no shell and no
  echo).

The binary, the token and the service script go into a **root-only**
directory.  `/var/local` itself is world writable, so a file that sits
directly in it can be replaced by any app on the TV - and the next boot
would start the replacement as root:

```sh
mkdir -p /var/local/root-only
chmod 700 /var/local/root-only
# the binary, the token (0600) and the service script (0755) go here
chattr +i /var/local/root-only
```

The immutable flag is what stops the directory itself from being renamed
out of the way; the files inside are protected by the 700 on the parent.
The pidfile and the state file stay in `/var/local` itself, because a
daemon cannot write into an immutable directory.

### 3. The token

One random 32-byte secret, hex, in two places: `/var/local/root-only/vidaa-su.token`
on the TV (0600) and `~/.config/vidaa-su/token` on the host (0600).  The
daemon **refuses to start without it** - a root lane that answers everybody
is the hole this closes.

```sh
openssl rand -hex 32 > ~/.config/vidaa-su/token
chmod 600 ~/.config/vidaa-su/token
```

### 4. Launch it at boot

**From `rc.local`** - copy `scripts/tv-service.sh` to the TV as
`/var/local/vidaa-su-service.sh` and add one line:

```sh
# /etc/rc.d/rc.local, or any boot script that runs as root
if [ -x /var/local/vidaa-su-service.sh ]; then
    /var/local/vidaa-su-service.sh &
fi
```

The script is **idempotent**: it starts the daemon only when no live one
holds the pidfile, so the boot entry and a supervisor can both call it
without ever running two daemons.  The plain line works too - the daemon
refuses to start a second copy while one is alive and says so in its log -
but the script keeps that out of the log.

**When `/etc` is read-only** - and on this firmware it is: `/` is a
`squashfs` mounted `ro`, so `rc.local` cannot be edited - the only lever
the stock boot script offers is the hook it already runs:

```sh
# /etc/rc.d/rc.local, as shipped:
#   if [ -e /var/local/otaTest.sh ]; then
#       chmod +x /var/local/otaTest.sh
#       /var/local/otaTest.sh &
#   fi
```

so the same service script goes into `/var/local/otaTest.sh`, or into any
script that it calls.  The [alvidaa project](https://github.com/SGNight/alvidaa)
does exactly this; its measured version is under
`docs/models/55M650ME/V0000.09.09C.P0930/`.

### 5. Check it

```sh
vidaa-su --host <tv-ip> status
```

`status` prints the daemon's pid, the resolver the TV sees, the apps it
knows and the lane's own state:

```
shell lane: awake (idle window 900 s, 3 s since the last client)
command lane: awake (3 s since the last client)
```

`asleep` means the root lane is not listening at all.  The client knocks
on the wake port by itself, so the next command wakes it - the host does
not have to know anything about it.

### 6. The firewall

**The daemon scopes itself** - it serves the TV's own home network and
refuses every other peer, and it writes a state file - one line per lane,
`shell awake <secs>` and `command asleep <secs>` - that the TV's own
hardening loop reads: while a lane sleeps,
the loop closes the ports in the firewall too, so they are not even
reachable.  The wake port (UDP 2325) stays open, because that is how the
lane is woken - and it opens nothing without the token.

## Use

The daemon, on the TV:

```sh
vidaa-su -p 2323 --cmd-port 2324 --pidfile /var/local/vidaa-su.pid \
  --token-file /var/local/root-only/vidaa-su.token \
  --state-file /var/local/vidaa-su.state \
  --idle-secs 900 --wake-port 2325
```

The client, on the host:

```sh
vidaa-su --host <ip> status
vidaa-su --host <ip> exec 'ls /var/local'
vidaa-su --host <ip> pull /remote/path ./local
vidaa-su --host <ip> push ./local /remote/path mode=0755
vidaa-su --host <ip> launch YouTube
vidaa-su --host <ip> reboot
```

The client finds the token at `~/.config/vidaa-su/token`, or at
`--token-file`.  When the lane is asleep the client knocks on the wake
port and waits for it to come up - the command does not have to be repeated.

**Which lane the client speaks.** The verbs above - `exec`, `pull`,
`push`, `launch`, `reboot` - go over the **command lane** (2324),
the line protocol.  The **shell lane** (2323) is the interactive one,
and this client never uses it; the JS client in the launcher
(`tools/launcher-host/root-channel.cjs`) speaks that lane, knocks
first, and falls back to it when the command lane is not there.

The difference matters when the lanes are tested.  A command over the
command lane says **nothing** about the shell lane's sleep: the shell
lane can be asleep - no listener, no firewall rule, `shell asleep` in
the state file - while the command lane still answers every request.
Only a client that talks to the shell lane can prove the sleep and the
knock that wakes it.

## Flags

| Flag | Default | What it does |
| --- | --- | --- |
| `-p PORT` | 2323 | the root shell lane |
| `--cmd-port PORT` | 2324 | the command lane |
| `--listen ADDR` | 0.0.0.0 | the address to bind |
| `--allow-any` | off | serve every peer, not only the home network |
| `--token-file PATH` | `/var/local/root-only/vidaa-su.token` | the shared secret |
| `--no-auth` | off | run without a token - the old, open lane |
| `--idle-secs N` | 900 | close a lane after N idle seconds (at least 1) |
| `--wake-port PORT` | 2325 | the UDP port the knock arrives on |
| `--state-file PATH` | `/var/local/vidaa-su.state` | one line per lane, for the firewall |
| `--session-secs N` | 1800 | the life limit of a root shell session |
| `--pidfile PATH` | - | write the pid, remove it on exit |
| `--shell PATH` | `/bin/sh` | the shell to run |

## Known limits

Three things this daemon does on purpose, so that nobody has to read the
source to find out:

* **A command that times out kills its shell, not its children.**  The
  command runs in the shell's own process group, and the timeout takes
  the shell down; a child the command started can outlive it.  The
  daemon has no dependencies, and a group kill needs one that the
  standard library does not have.  The children of a timed-out command
  are the owner's own - they were root to begin with.
* **`exec` takes a command line, not an argv.**  The arguments are
  joined with a space, so `exec sh -c "echo a b"` arrives as
  `sh -c echo a b`.  Quote the whole command instead:
  `exec "sh -c 'echo a b'"`.
* **Every refused client is logged.**  A wrong token from the LAN is
  logged with the address.  The log is trimmed by the service script, so
  it cannot fill the partition - but a flood of wrong tokens is visible
  in it, on purpose.

## The reboot

`REBOOT` answers `rebooting` only when the reboot binary is really
there: if it is missing, the answer is an error instead of a promise the
TV cannot keep.  The binary is `/bin/reboot`, and
`VIDAA_SU_REBOOT` points it somewhere else - the daemon's environment
comes from the root-owned service script, so nobody else can move it,
and the tests use it to check the answer without rebooting the machine
the test runs on.

## Teardown

```sh
kill "$(cat /var/local/vidaa-su.pid)"   # it removes its own pidfile
chattr -i /var/local/root-only
rm -rf /var/local/root-only
```

and drop the boot entry.  Nothing else is left: the daemon writes one
pidfile, one state file and one log.

## Built for

Toshiba 55M650ME, `V0000.09.09C.P0930`, VIDAA `U09.09`, MTK9602 (armv7l) - a
TV with no port 22 and no dropbear, which is why the root lane had to be
built first. The measurements and the traps are in the
[alvidaa project](https://github.com/SGNight/alvidaa), under
`docs/models/55M650ME/V0000.09.09C.P0930/`.

## License

MIT - see [LICENSE](LICENSE).
