#!/bin/sh
# Start the vidaa-su daemon on the TV.
#
# This is the rc.local entry, as a file of its own:
#
#   if [ -x /var/local/vidaa-su-service.sh ]; then
#       /var/local/vidaa-su-service.sh &
#   fi
#
# It is idempotent: the daemon is started only when no live one holds the
# pidfile, so the boot entry and a supervisor can both call it without
# ever running two daemons.
#
# v2 (2026-12-15): the lane sleeps, and it wants a token.
#   - the daemon closes both ports after 15 idle minutes and opens them
#     again when the host knocks on the wake port (2325) carrying the
#     token.  Nothing is listening on the root lane for the rest of the
#     day, and the ports are not even reachable in the firewall.
#   - the token, the binary and this script live in /var/local/root-only,
#     which is root-only and immutable: an app on the TV cannot replace
#     the root daemon that the next boot starts.
#   - the state file tells the hardening loop whether the ports are open,
#     so the firewall opens them only while the lane is awake.
#   - no core dumps: the daemon's memory holds the token.
#   - the log is kept small: the TV's /var/local is 105 MB.
umask 077
BASE=/var/local
ROOTDIR=$BASE/root-only
BIN=$ROOTDIR/vidaa-su
PIDFILE=$BASE/vidaa-su.pid
LOG=$BASE/vidaa-su.log
TOKEN=$ROOTDIR/vidaa-su.token
STATE=$BASE/vidaa-su.state
IDLE=900
WAKE=2325
export PATH=$BASE/bin:$PATH

# no daemon, no binary, nothing to do
[ -x $BIN ] || exit 0

# The token is the daemon's lifeline: without it the lanes do not open, so
# there is no point in starting a daemon that would refuse every client.
[ -s $TOKEN ] || exit 0

# no core dumps: the daemon's memory holds the token
ulimit -c 0 2>/dev/null

# keep the log small
if [ -f $LOG ]; then
  SIZE=$(stat -c %s $LOG 2>/dev/null)
  case "$SIZE" in ''|*[!0-9]*) SIZE=0 ;; esac
  if [ "$SIZE" -gt 262144 ]; then
    tail -c 65536 $LOG > $LOG.trim 2>/dev/null && mv $LOG.trim $LOG
  fi
fi

# Is a live daemon already running?  A pid that merely exists is not
# enough: after a reboot the kernel hands the old pids to other
# processes, and the pidfile on the persistent partition still names one
# of them.  The cmdline tells them apart.
#
# The pidfile is read ONCE, with no test first: a test and a read are two
# moments, and the daemon removes its own pidfile as it exits - between
# the two, the file is gone and the read fails.  One read, no window.
# The cmdline has to START with the binary's path.  A loose "does it
# mention vidaa-su" match also matches this very script
# (/bin/sh /var/local/vidaa-su-service.sh), so a pid that the kernel
# handed to one of these shells after a reboot would look like a live
# daemon - and the root lane would never come up.
SPID=$(cat $PIDFILE 2>/dev/null)
if [ -n "$SPID" ] && [ -d "/proc/$SPID" ]; then
  CL=$(cat "/proc/$SPID/cmdline" 2>/dev/null)
  case "$CL" in
    "$BIN"*) case "$CL" in *--host*) ;; *) exit 0 ;; esac ;;
  esac
fi

# The pidfile is NOT deleted before the launch: vidaa-su reads it itself,
# refuses to start when a live daemon holds it, and takes over a stale
# one.  Deleting it first throws that guard away.
"$BIN" -p 2323 --cmd-port 2324 --pidfile $PIDFILE   --token-file $TOKEN --state-file $STATE   --idle-secs $IDLE --wake-port $WAKE >> $LOG 2>&1 &
