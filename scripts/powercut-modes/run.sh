#!/bin/bash
# Disconnect test for every SQLite journal mode; see README.md. Run it in a
# throwaway privileged container: it makes file systems on $DEV, a virtual disk.
#
#   ARMS="fs/mode/call/disk:count ..."
#     fs    ext4 | xfs | btrfs
#     mode  wal | walgrow | delete | delete-extra | truncate | persist
#     call  fsync | fdatasync
#     disk  honest  saves on a flush; unflushed sectors are lost or partly kept
#           torn    as honest, and half of the kept sectors are half new, half old
#           liar    confirms a flush at once, saves every 0.5 s
#           deaf    never saves (the control: everything must be lost)
#   DEV=/dev/nbdN  FD=delay per flush  MB=disk size  BIN=dir of the two programs  OUT=results dir
#
# The acknowledgement list is kept outside the pulled disk.
set -u
T=/t; mkdir -p $T/acks $T/data; BN=$(basename "$DEV"); S=/sys/block/$BN/size; B=${BIN:-/b}; O=${OUT:-/out}; R=$O/$BN.tsv; FD=${FD:-1ms}
[ "$(cat "$S")" = 0 ] || { echo "REFUSED: $DEV in use"; exit 9; }
DP=""; trap 'umount -l $T/data 2>/dev/null; [ -n "$DP" ] && kill -TERM $DP 2>/dev/null' EXIT
disk() { local _
  for _ in $(seq 60); do
    rm -f $T/disk.log; $B/nbddisk -dev "$DEV" -mb ${MB:-512} -img $T/d2.img "$@" > $T/disk.log 2>&1 & DP=$!
    for _ in $(seq 50); do
      grep -q READY $T/disk.log 2>/dev/null && [ "$(cat "$S")" != 0 ] && return 0
      kill -0 $DP 2>/dev/null || break; sleep 0.1; done
    sleep 0.25; done
  cat $T/disk.log; return 1; }
off() { kill -"$1" $DP; wait $DP 2>/dev/null; for _ in $(seq 50); do [ "$(cat "$S")" = 0 ] && break; sleep 0.1; done; sleep 0.2; }
mk() { case $1 in ext4) mkfs.ext4 -q -F "$DEV" ;; xfs) mkfs.xfs -q -f "$DEV" ;; btrfs) mkfs.btrfs -q -f "$DEV" ;; esac; }
ck() { case $1 in ext4) e2fsck -fn "$DEV" ;; xfs) xfs_repair -n "$DEV" ;; btrfs) btrfs check --readonly "$DEV" ;; esac > $T/f.log 2>&1; echo $?; }
for spec in $ARMS; do IFS=/ read -r fs mode call kind <<< "${spec%%:*}"; cnt=${spec##*:}
  F=-fdatasync=false; [ $call = fdatasync ] && F=-fdatasync=true
  for n in $(seq "$cnt"); do
    grep -q "^$fs	$mode	$call	$kind	$n	" $R 2>/dev/null && continue
    RANDOM=$((n * 131 + 7)); case $((RANDOM % 3)) in 0) keep=0 ;; 1) keep=0.5 ;; 2) keep=0.9 ;; esac
    after=$((RANDOM % 2)).$((3 + RANDOM % 7)); X=""
    case $kind in torn) X="-tear 0.5"; [ $keep = 0 ] && keep=0.7 ;; liar) X=-lie ;; deaf) X="-lie -lieevery 9h"; keep=0 ;; esac
    rm -f $T/d2.img $T/acks/a; disk || exit 8
    mk $fs; mount "$DEV" $T/data || exit 7; mkdir $T/data/k; umount $T/data; off TERM
    disk -flushdelay "$FD" -keep $keep -seed "$n" $X || exit 8
    unshare -m -p -f --kill-child=KILL bash -c "mount $DEV $T/data && $B/syncpull write -db $T/data/k/x.db -acks $T/acks/a -mode $mode $F" > $T/w.log 2>&1 & W=$!
    for _ in $(seq 100); do [ "$(cat $T/acks/a 2>/dev/null | wc -l)" -ge 3 ] && break; sleep 0.05; done
    sleep "$after"; kill -0 $W 2>/dev/null || { echo "writer died early: $(cat $T/w.log)"; exit 6; }
    kill -USR1 $DP; sleep 0.4; dl=$(grep -h DISK_OFF $T/disk.log | cut -d' ' -f2-)
    kill -KILL $W 2>/dev/null; wait $W 2>/dev/null; sleep 0.2; off TERM
    for _ in $(seq 100); do [ -e /sys/fs/$fs/$BN ] || break; sleep 0.1; done
    disk || { echo "no reconnect"; exit 8; }
    m=ok; mount "$DEV" $T/data 2> $T/m.log || { m=FAILED; [ $fs = ext4 ] && { e2fsck -fy "$DEV" > $O/$fs-$mode-$call-$kind-$n.fsck 2>&1; fr=$?; mount "$DEV" $T/data 2>> $T/m.log && m=after_fsck_$fr; }; }
    v="RESULT=NO_MOUNT"; fk=-
    if [ $m != FAILED ]; then
      if [ -f $T/data/k/x.db ]; then hot=0; [ -e $T/data/k/x.db-journal ] && hot=1; v=$($B/syncpull verify -db $T/data/k/x.db -acks $T/acks/a -mode $mode $F 2>&1 | tail -1 | cut -c1-260); v="$v journal_left=$hot"; else v="RESULT=NO_FILE acked=$(wc -l < $T/acks/a)"; fi
      umount $T/data; fk=$(ck $fs)
    fi
    off TERM
    printf '%s\t%s\t%s\t%s\t%s\tkeep=%s after=%s\t%s\tmount=%s fsck=%s\t%s\n' $fs $mode $call $kind "$n" $keep "$after" "$dl" $m $fk "$v" | tee -a $R
  done
done
echo PULLS_DONE
