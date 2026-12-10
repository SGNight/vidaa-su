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
  `armv7-unknown-linux-musleabihf`; 537 KB on the TV, nothing to install
  beside it.
- **Two lanes** - a plain root shell (2323) and a command lane (2324) whose
  output is exactly what the command printed.
- **Raw file transfer** - `PUSH` and `PULL` move bytes with no base64, no
  shell and no echo.  A push lands on a temp file and is renamed over the
  target, so a push that dies half way leaves the old file, not a broken
  one.
- **LAN-scoped by the daemon** - it serves the TV's own home network and
  refuses anything else, which iptables cannot do on this firmware.
- **No password** - this is a root shell on the TV, and the only thing
  between it and the rest of the household network is the check above.
  Keep the TV on a network you trust.  To take the lane down, make the
  binary non-executable (`chmod -x /var/local/vidaa-su`) - the boot
  supervisor then leaves it alone.  `chmod 755` brings it back.
- **Never-touch paths** - `PUSH` refuses `/OAD`, the read-only system
  partitions, the raw eMMC, the factory-reset trigger and the OTA marker. A
  match is a refusal, never a warning.
- **Bounded** - 8 shell sessions, 4 command sessions, 64 MB per transfer, a
  120 s exec timeout and an 8 MB output cap.
- **A clean exit** - the pidfile is removed on `SIGTERM`/`SIGINT`, and a
  second daemon refuses to start while the first is alive.

## Install

The daemon is **one static file and one boot entry**.  Nothing else goes on
the TV, and nothing else is needed from another project.

### 1. Build it

```sh
./scripts/build.sh        # target/armv7-unknown-linux-musleabihf/release/vidaa-su
cargo test --release      # 17 tests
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

The file has to land at `/var/local/vidaa-su` and be executable:

```sh
chmod 755 /var/local/vidaa-su
```

The bridge does not carry the exec bit.

### 3. Launch it at boot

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

### 4. Check it

```sh
vidaa-su --host <tv-ip> status
```

`status` prints the daemon's pid, the resolver the TV sees and the apps it
knows.  A daemon that is not up answers with a **refused** connection, not
a timeout - the difference tells you whether anything is listening.

`dns_filter: present` says the adblocker filter is running on the TV.  It
looks at the pid in the filter's pidfile and reads that process' command
line, so a pidfile left over from before a reboot is not mistaken for a
live resolver.

### 5. The firewall

**None is needed.**  The daemon scopes itself: it serves the TV's own home
network and refuses every other peer.  On this firmware the INPUT policy
is `ACCEPT`, so an iptables rule cannot do that - the check is in the
daemon, and it is the one that counts.

## Use

The daemon, on the TV:

```sh
vidaa-su -p 2323 --cmd-port 2324 --pidfile /var/local/vidaa-su.pid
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

## Teardown

```sh
kill "$(cat /var/local/vidaa-su.pid)"   # it removes its own pidfile
rm -f /var/local/vidaa-su
```

and drop the boot entry.  Nothing else is left: the daemon writes one
pidfile and one log.

## Built for

Toshiba 55M650ME, `V0000.09.09C.P0930`, VIDAA `U09.09`, MTK9602 (armv7l) - a
TV with no port 22 and no dropbear, which is why the root lane had to be
built first. The measurements and the traps are in the
[alvidaa project](https://github.com/SGNight/alvidaa), under
`docs/models/55M650ME/V0000.09.09C.P0930/`.

## License

MIT - see [LICENSE](LICENSE).
