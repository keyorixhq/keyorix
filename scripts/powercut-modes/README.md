# Disconnect test for every SQLite journal mode

Checks that commits SQLite has acknowledged survive when the disk disappears
under load, with `fsync` and with `fdatasync`, in each journal mode of the Go
driver `modernc.org/sqlite`. It uses only the driver, no Keyorix code.
[`scripts/powercut`](../powercut) tests the Keyorix write path instead, in WAL.

- `nbddisk` is a virtual disk (NBD) with a volatile write cache. It keeps
  writes in memory until the kernel asks for a flush. When it is disconnected,
  unflushed sectors are lost, or a random part of them survives, whole or torn.
  It can also confirm flushes without saving.
- `syncpull` writes numbered rows, one transaction each, and records every
  acknowledged number on another disk. After the disconnect it checks that each
  one is there, that every row has the right content and that no transaction is
  half applied.
- `run.sh` puts the two together.

## Run it

You need Docker on a Linux kernel with the `nbd` module, and a free `/dev/nbd2`.

```sh
mkdir -p /tmp/modes/bin /tmp/modes/out
CGO_ENABLED=0 GOOS=linux go build -o /tmp/modes/bin ./scripts/powercut-modes/...

docker run --rm --privileged --network none \
  -e DEV=/dev/nbd2 \
  -e ARMS="ext4/wal/fdatasync/honest:10 ext4/delete-extra/fdatasync/honest:10 ext4/wal/fdatasync/deaf:2" \
  -v /tmp/modes/bin:/b:ro -v /tmp/modes/out:/out \
  -v "$PWD/scripts/powercut-modes/run.sh:/run.sh:ro" \
  ubuntu:24.04 bash /run.sh
```

XFS and btrfs need `xfsprogs` and `btrfs-progs` in the image. Each disconnect
takes 3 to 6 seconds and prints one line.

| Result | Meaning |
|---|---|
| `PASS` | every acknowledged commit is there, the database is intact |
| `LOST` | the newest acknowledged commits are missing, the rest is intact |
| `DAMAGED`, `UNREADABLE`, `NO_FILE`, `NO_MOUNT` | worse |

Always run the `deaf` disk too. It never saves anything, so every run on it
must lose everything; if one passes, the test does not work on your machine.

## What to expect

With `honest` and `torn` disks: `PASS` in every mode except `delete`. There the
last commit can be missing with either call. SQLite
[documents this](https://www.sqlite.org/pragma.html#pragma_synchronous) for
`journal_mode=DELETE` with `synchronous=FULL`; `delete-extra` avoids it.

With a `liar` disk expect losses and broken databases with either call.

The results are in
[the driver's issue](https://github.com/modernc-org/sqlite/issues/10#issuecomment-8291985765).

## What it does not show

A virtual disk is not flash memory and a disconnect is not a power cut of a
whole machine. A `PASS` means "nothing was lost in this run on this kernel and
file system".
