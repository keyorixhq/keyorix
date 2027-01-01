#!/usr/bin/env bash
# Power-cut test for the SQLite backend on a dm-flakey device.
#
#   sudo scripts/powercut/run-dmflakey.sh --bin ./powercut [--fs ext4|xfs|btrfs|zfs] [--fdatasync] [--n 20000] [--run-secs 5]
#   sudo scripts/powercut/run-dmflakey.sh --bin ./powercut --standard [--sync-interval 500ms] [--slack 100ms]
#   sudo scripts/powercut/run-dmflakey.sh --bin ./powercut --no-sync-control [--fs ...]
#
# Without --fdatasync the writer commits with fsync (it passes -fdatasync=false
# explicitly, whatever the server default is); with it, with fdatasync.
#
# --fs picks the filesystem on the flakey device (default ext4). ext4, xfs and
# btrfs are made with mkfs and checked with e2fsck -fn, xfs_repair -n and
# btrfs check --readonly. zfs creates a one-disk pool on the device, exports it
# at the cut, re-imports it (the intent log is replayed) and checks it with a
# scrub; it needs a large image, so --size-mb defaults to 24576 for zfs (a
# sparse file: 512 MB filled up within seconds and left a suspended pool).
#
# --no-sync-control is the negative control: the writer runs under strace with
# fsync, fdatasync and sync_file_range turned into no-ops that return 0
# (strace -e inject=...:retval=0, needs strace >= 4.16 on PATH). Commits are
# then acknowledged without ever reaching the device, so the cut MUST lose
# acknowledged commits: the script exits 0 only when verify reports a loss, and
# exits 6 when nothing was lost (the cut did not model a power loss, and a
# PASS of the real variants proves nothing on this setup).
#
# The script re-executes itself in a private mount namespace (unshare -m
# --propagation private), so no mount of the run is visible to, or held open
# by, the rest of the system; without it `dmsetup remove` intermittently
# failed with "busy" after the cut.
#
# --standard runs audit_durability standard: one worker commits successful
# secret.read audits (the synchronous=NORMAL connection, made durable by the
# -wal sync task every --sync-interval), and verify accepts only a lost tail of
# rows acknowledged no more than --sync-interval + --slack before the cut
# (ADR-112 Amendment 8).
#
# Needs root, a Linux kernel with dm-flakey (modprobe dm-flakey), dmsetup,
# losetup, unshare, and the tools of the chosen filesystem (mkfs.ext4 + e2fsck,
# mkfs.xfs + xfs_repair, mkfs.btrfs + btrfs, or zpool + zfs). It works on a sparse file behind a loop device it
# creates itself; it never touches an existing block device.
#
# Sequence:
#   1. the filesystem (default ext4) on loop -> dm-flakey (healthy "linear"-like state: up forever).
#   2. `powercut write` commits audit events on that filesystem and records each
#      acknowledgement (index + timestamp) on the HOST filesystem.
#   3. After --run-secs: record the cut time, suspend the device, reload it as
#      flakey with drop_writes (every write silently dropped), resume. Writers
#      keep "succeeding" for 1s; those acks promise nothing and are excluded.
#   4. kill -9 the writer, force-unmount, remove the mapping (page cache of the
#      device is discarded: this is the power cut).
#   5. Recreate the mapping healthy, mount (the journal or intent log is
#      replayed), then `powercut verify`: PRAGMA integrity_check, audit hash
#      chain, and every commit acknowledged before the cut is present. Then the
#      filesystem check (zfs: a scrub); a non-clean check fails the run (exit 5).
#
# What this does NOT model: a disk whose volatile write cache lies about
# flushes, torn sector writes, network filesystems or cloud block volumes.
# dm-flakey drops whole bios after the point it is switched; flushes issued
# before the switch are honoured. A PASS means "no acknowledged commit lost on
# this filesystem over dm-flakey in this run", not a proof for all power-loss
# behaviour.
set -euo pipefail

BIN=""
FDATASYNC=-fdatasync=false
FS=ext4
NOSYNC=0
N=20000
RUN_SECS=5
WORKERS=4
SIZE_MB=""
WORK=/var/tmp/powercut
MODE=()

ORIG_ARGS=("$@")
while [ $# -gt 0 ]; do
  case "$1" in
    --bin) BIN=$2; shift 2 ;;
    --fdatasync) FDATASYNC=-fdatasync=true; shift ;;
    --fs) FS=$2; shift 2 ;;
    --no-sync-control) NOSYNC=1; shift ;;
    --n) N=$2; shift 2 ;;
    --run-secs) RUN_SECS=$2; shift 2 ;;
    --workers) WORKERS=$2; shift 2 ;;
    --size-mb) SIZE_MB=$2; shift 2 ;;
    --work) WORK=$2; shift 2 ;;
    --standard) MODE+=(-durability standard -event secret.read); WORKERS=1; shift ;;
    --sync-interval) MODE+=(-sync-interval "$2"); shift 2 ;;
    --slack) MODE+=(-slack "$2"); shift 2 ;;
    *) echo "unknown arg $1" >&2; exit 2 ;;
  esac
done

[ -n "$BIN" ] || { echo "--bin is required" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "must run as root (dmsetup/losetup/mount)" >&2; exit 2; }
case "$FS" in
  ext4) TOOLS=(mkfs.ext4 e2fsck) ;;
  xfs) TOOLS=(mkfs.xfs xfs_repair) ;;
  btrfs) TOOLS=(mkfs.btrfs btrfs) ;;
  zfs) TOOLS=(zpool zfs) ;;
  *) echo "--fs must be ext4, xfs, btrfs or zfs" >&2; exit 2 ;;
esac
if [ -z "$SIZE_MB" ]; then
  if [ "$FS" = zfs ]; then SIZE_MB=24576; else SIZE_MB=512; fi
fi
for c in dmsetup losetup unshare mount umount blockdev findmnt "${TOOLS[@]}"; do
  command -v "$c" >/dev/null || { echo "missing command: $c" >&2; exit 2; }
done
if [ "$NOSYNC" = 1 ]; then
  command -v strace >/dev/null || { echo "--no-sync-control needs strace (>= 4.16) on PATH" >&2; exit 2; }
fi
# Private mount namespace: re-exec once; the marker stops the recursion.
if [ "${POWERCUT_PRIVATE_NS:-}" != 1 ]; then
  exec env POWERCUT_PRIVATE_NS=1 unshare -m --propagation private "$0" "${ORIG_ARGS[@]}"
fi
modprobe dm-flakey 2>/dev/null || true
grep -q '^flakey' <<<"$(dmsetup targets)" || { echo "kernel has no dm-flakey target" >&2; exit 2; }

NAME=powercut-$$
IMG=$WORK/$NAME.img
MNT=$WORK/$NAME.mnt
ACKS=$WORK/$NAME.acks
LOOP=""
WPID=""
mkdir -p "$WORK" "$MNT"

# Every action that changes the machine (loop device, device-mapper table,
# filesystem, mount, writer, cut) is logged with a UTC time to
# $WORK/$NAME.actions.log, so a run that stops half way shows what to undo.
ACTIONS_LOG=$WORK/$NAME.actions.log
klog_act() {
  printf '%s run-dmflakey: ACT %s%s\n' "$(date -u +%FT%TZ)" "$1" "${2:+ -> $2}" >> "$ACTIONS_LOG" 2>/dev/null || true
}
klog_act "start" "fs=$FS mode=${MODE[*]:-strict} sync=$FDATASYNC no_sync_control=$NOSYNC n=$N workers=$WORKERS work=$WORK"

cleanup() {
  klog_act "cleanup" "kill writer, umount $MNT, dmsetup remove $NAME, losetup -d ${LOOP:-none}, rm $IMG"
  [ -n "$WPID" ] && kill -9 "$WPID" 2>/dev/null || true
  if [ "$FS" = zfs ]; then
    zpool export -f "$NAME" 2>/dev/null || true
  else
    mountpoint -q "$MNT" && umount -l "$MNT" || true
  fi
  dmsetup remove --retry "$NAME" 2>/dev/null || true
  [ -n "$LOOP" ] && losetup -d "$LOOP" 2>/dev/null || true
  rm -f "$IMG"
  rmdir "$MNT" 2>/dev/null || true
}
trap cleanup EXIT

truncate -s "${SIZE_MB}M" "$IMG"
LOOP=$(losetup -f --show "$IMG")
klog_act "losetup" "$LOOP on $IMG (${SIZE_MB}M)"
SECTORS=$(blockdev --getsz "$LOOP")

healthy_table() { echo "0 $SECTORS flakey $LOOP 0 1 0"; }
dropping_table() { echo "0 $SECTORS flakey $LOOP 0 0 1 1 drop_writes"; }

make_fs() { # filesystem on the healthy device, mounted at $MNT
  case "$FS" in
    ext4) mkfs.ext4 -q -F "/dev/mapper/$NAME" ;;
    xfs) mkfs.xfs -q -f "/dev/mapper/$NAME" ;;
    btrfs) mkfs.btrfs -q -f "/dev/mapper/$NAME" ;;
    zfs) zpool create -f -o ashift=12 -o cachefile=none -O mountpoint="$MNT" "$NAME" "/dev/mapper/$NAME"; return ;;
  esac
  mount "/dev/mapper/$NAME" "$MNT"
}
unmount_fs() { # $1 = lazy: after the cut (writes are dropped, nothing reaches the device)
  if [ "$FS" = zfs ]; then
    zpool export -f "$NAME"
  elif [ "${1:-}" = lazy ]; then
    umount -l "$MNT" || true
  else
    umount "$MNT"
  fi
}
remount_fs() { # the journal (ext4, xfs), the log tree (btrfs) or the intent log (zfs) is replayed here
  if [ "$FS" = zfs ]; then
    zpool import -f -N -o cachefile=none -d "/dev/mapper/$NAME" "$NAME"
    zfs mount "$NAME"
  else
    mount "/dev/mapper/$NAME" "$MNT"
  fi
}
check_fs() { # exit 0 when the filesystem is clean; zfs keeps its pool status in $1
  case "$FS" in
    ext4) e2fsck -fn "/dev/mapper/$NAME" ;;
    xfs) xfs_repair -n "/dev/mapper/$NAME" ;;
    btrfs) btrfs check --readonly "/dev/mapper/$NAME" ;;
    zfs)
      zpool scrub -w "$NAME" && zpool status -v "$NAME" >"$1" 2>&1
      cat "$1"
      grep -q "errors: No known data errors" "$1" && grep -q "scrub repaired 0B in .* with 0 errors" "$1"
      return
      ;;
  esac
}

klog_act "dmsetup create, make $FS, mount" "/dev/mapper/$NAME on $MNT"
healthy_table | dmsetup create "$NAME"
make_fs
FSTYPE=$(findmnt -no FSTYPE "$MNT")
[ "$FSTYPE" = "$FS" ] || { echo "mounted $FSTYPE, wanted $FS" >&2; exit 2; }
echo "device=/dev/mapper/$NAME backing=$IMG ($(df -P "$WORK" | tail -1 | awk '{print $1}')) fs=$FSTYPE sync=$FDATASYNC no_sync_control=$NOSYNC mode=${MODE[*]:-strict} workers=$WORKERS"

WRAP=()
if [ "$NOSYNC" = 1 ]; then
  # Every sync call returns 0 without running: acknowledged commits stay in the page cache.
  WRAP=(strace -D -f -qq -o /dev/null -e 'trace=fsync,fdatasync,sync_file_range' -e 'inject=fsync,fdatasync,sync_file_range:retval=0')
fi
: >"$ACKS"
${WRAP[@]+"${WRAP[@]}"} "$BIN" write -db "$MNT/pc.db" -acks "$ACKS" "$FDATASYNC" -n "$N" -workers "$WORKERS" ${MODE[@]+"${MODE[@]}"} &
WPID=$!
klog_act "writer started" "pid $WPID"
sleep "$RUN_SECS"
kill -0 "$WPID" 2>/dev/null || { echo "writer finished before the cut; raise --n or lower --run-secs" >&2; exit 3; }

CUT_NS=$(date +%s%N)
klog_act "power cut (drop_writes)" "$NAME at $CUT_NS"
# --nolockfs: a plain suspend freezes the filesystem first (freeze_super, then
# sync_filesystem), which writes every dirty page and the journal to the device
# BEFORE the drop table loads. That would make durable whatever the commit's own
# sync call left unsynced, so the run could not tell fsync from fdatasync.
# xfstests' dm-flakey helper uses --nolockfs for the same reason.
dmsetup suspend --nolockfs "$NAME"
dropping_table | dmsetup load "$NAME"
dmsetup resume "$NAME"
sleep 1
kill -9 "$WPID" 2>/dev/null || true
wait "$WPID" 2>/dev/null || true
WPID=""

unmount_fs lazy
dmsetup remove --retry "$NAME"
blockdev --flushbufs "$LOOP"

klog_act "remount after the cut" "/dev/mapper/$NAME on $MNT"
healthy_table | dmsetup create "$NAME"
remount_fs
set +e
"$BIN" verify -db "$MNT/pc.db" -acks "$ACKS" -cutoff-ns "$CUT_NS" ${MODE[@]+"${MODE[@]}"}
RC=$?
set -e

# Positive control: judged against ALL acks (no cutoff), the run must FAIL,
# because commits acknowledged after the cut were dropped. If it passes, the
# drop never took effect and the PASS above proved nothing.
set +e
"$BIN" verify -db "$MNT/pc.db" -acks "$ACKS" ${MODE[@]+"${MODE[@]}"} >"$WORK/$NAME.control.txt" 2>&1
CRC=$?
set -e
if [ "$CRC" = 0 ]; then
  echo "CONTROL FAILED: commits acknowledged after the cut were all present; dm-flakey dropped nothing, result is vacuous" >&2
  RC=4
else
  echo "control ok: $(grep -m1 '^acknowledged_before_cut=' "$WORK/$NAME.control.txt")"
fi
[ "$FS" = zfs ] || unmount_fs
set +e
check_fs "$WORK/$NAME.zpool-status.txt" >"$WORK/$NAME.e2fsck.txt" 2>&1
FRC=$?
set -e
if [ "$FRC" = 0 ]; then
  FSCK=clean
else
  FSCK="exit-$FRC"
  echo "FSCK FAILED: the $FS check reported problems after the power cut" >&2
  [ "$RC" = 0 ] && RC=5
fi
echo "e2fsck=$FSCK fs=$FS (log: $WORK/$NAME.e2fsck.txt)"
if [ "$NOSYNC" = 1 ]; then
  # Negative control: with every sync a no-op the cut must lose acknowledged commits.
  if [ "$RC" = 1 ]; then
    echo "NO-SYNC CONTROL OK: acknowledged commits were lost with syncs disabled, so this setup can detect a missing sync"
    RC=0
  elif [ "$RC" = 0 ]; then
    echo "NO-SYNC CONTROL FAILED: nothing was lost although no sync reached the device; this setup cannot tell a durable commit from a lucky one" >&2
    RC=6
  fi
fi
klog_act "done" "verify_rc=$RC control_rc=$CRC e2fsck=$FSCK"
exit "$RC"
