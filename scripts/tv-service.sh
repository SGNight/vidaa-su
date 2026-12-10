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
umask 022
BASE=/var/local
BIN=$BASE/vidaa-su
PIDFILE=$BASE/vidaa-su.pid
LOG=$BASE/vidaa-su.log
export PATH=$BASE/bin:$PATH

# no daemon, no binary, nothing to do
[ -x $BIN ] || exit 0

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
"$BIN" -p 2323 --cmd-port 2324 --pidfile $PIDFILE >> $LOG 2>&1 &
