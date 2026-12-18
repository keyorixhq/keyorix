#!/usr/bin/env bash
# prepare-connected-copy-selftest.sh: red/green test of the copy-then-hash rule of prepare-connected.sh.
#
#   scripts/airgap-proof/prepare-connected-copy-selftest.sh
#   PC=/path/to/other/prepare-connected.sh scripts/airgap-proof/prepare-connected-copy-selftest.sh
#
# prepare-connected.sh hashes the downloaded binaries (sha256sum -c) and later runs
# keyorix_linux_amd64 and bundles both binaries. A same-uid swap of the download directory between the
# hash check and that use is an A-B-A (the #5536 class, binaries instead of checksums.txt). Here a fake
# sha256sum (and a fake go, so a second window opens just before the build) swaps an EVIL binary into
# the download directory right after a successful check. Everything else is stubbed: curl serves the
# fixtures, cosign accepts, git/go/openssl/python3/base64 are fakes, the "binary" is a script that
# logs which identity it has, and the fake airgapkit puts the bytes it was given into the bundle.
# A script that re-reads the download directory runs and ships EVIL; one that hashes a private copy and
# uses only that copy runs and ships GOOD.
# PC overrides the script under test (used for the red proof against the pre-fix shape); it must sit
# next to its sibling scripts (verify-signed-checksums.sh, checksum-names.sh, airgapkit/).
# Exit 0 only when every case passed. Needs bash, mktemp, shasum, cmp, grep.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PC=${PC:-$HERE/prepare-connected.sh}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
fail=0
ok() { printf 'ok   %s\n' "$*"; }
bad() { printf 'FAIL %s\n' "$*"; fail=1; }

sha() { shasum -a 256 "$1" | cut -d' ' -f1; }

mkdir -p "$WORK/bin" "$WORK/serve"
for id in good evil; do
	for name in keyorix_linux_amd64 keyorix-server-airgap_linux_amd64; do
		mkdir -p "$WORK/$id"
		cat >"$WORK/$id/$name" <<SH
#!/bin/sh
# ${id}-binary $name
echo "RAN ID=$id $name \$*" >>"\$RUNLOG"
if [ "\$1 \$2" = "trust keygen" ]; then
	shift 2
	# like the real binary: --help lists --valid-until, and keygen refuses a call without it (exit 2)
	[ "\$1" = --help ] && { echo "  --valid-until string   last valid day, YYYY-MM-DD (required)"; exit 0; }
	vu=
	while [ \$# -gt 0 ]; do case \$1 in --key-id) k=\$2; shift 2 ;; --dir) d=\$2; shift 2 ;; --valid-until) vu=\$2; shift 2 ;; *) shift 2 ;; esac; done
	[ -n "\$vu" ] || { echo "Error: --valid-until YYYY-MM-DD is required" >&2; exit 2; }
	echo key >"\$d/\$k.private.pem"; echo pub >"\$d/\$k.public.pem"
fi
SH
		chmod +x "$WORK/$id/$name"
	done
done
cp "$WORK/good/"* "$WORK/serve/"
printf '%s  keyorix_linux_amd64\n%s  keyorix-server-airgap_linux_amd64\n' \
	"$(sha "$WORK/good/keyorix_linux_amd64")" "$(sha "$WORK/good/keyorix-server-airgap_linux_amd64")" >"$WORK/serve/checksums.txt"
echo sig >"$WORK/serve/checksums.txt.sig"
echo pem >"$WORK/serve/checksums.txt.pem"

# the swap: the attacker replaces the downloaded binaries in the download directory
cat >"$WORK/swap.sh" <<'SH'
#!/bin/sh
[ -d "$FAKE_DL" ] && [ -n "${DO_SWAP:-}" ] || exit 0
for n in keyorix_linux_amd64 keyorix-server-airgap_linux_amd64; do
	[ -e "$FAKE_DL/$n" ] && cp "$EVIL_DIR/$n" "$FAKE_DL/$n"
done
exit 0
SH
# sha256sum: the real check (shasum), then the swap right after a successful list check; the pinned
# cosign check (`-c -`) cannot match a fake cosign and is accepted.
cat >"$WORK/bin/sha256sum" <<'SH'
#!/bin/sh
case " $* " in *" -c - "*) cat >/dev/null; exit 0 ;; esac
if [ "$1" = -c ]; then
	shasum -a 256 -c "$2" || exit $?
	"$SWAP"
	exit 0
fi
exec shasum -a 256 "$@"
SH
cat >"$WORK/bin/curl" <<'SH'
#!/bin/sh
out= url=
while [ $# -gt 0 ]; do case $1 in -fsSLo) out=$2; shift 2 ;; *) url=$1; shift ;; esac; done
cp "$SERVE/${url##*/}" "$out"
SH
cat >"$WORK/bin/git" <<'SH'
#!/bin/sh
case "$*" in
*clone*)
	for d; do :; done
	mkdir -p "$d/.git" "$d/cli" "$d/server" "$d/scripts/release" "$d/docs"
	: >"$d/INSTALL-WITH-AI.md"; : >"$d/QUICK_START.md"; : >"$d/README.md"; : >"$d/scripts/release/verify-release.sh" ;;
*rev-parse*) echo abc1234 ;;
esac
SH
cat >"$WORK/bin/go" <<'SH'
#!/bin/sh
"$SWAP"
while [ $# -gt 0 ]; do case $1 in -o) out=$2; shift 2 ;; *) shift ;; esac; done
case "$out" in
*/airgapkit) cp "$KIT" "$out"; chmod +x "$out" ;;
*) echo built >"$out" ;;
esac
SH
cat >"$WORK/kit" <<'SH'
#!/bin/sh
cmd=$1; shift
while [ $# -gt 0 ]; do case $1 in --src) src=$2; shift 2 ;; --out) out=$2; shift 2 ;; *) shift ;; esac; done
case $cmd in
bundle-build) cat "$src"/bin/* >"$out" ;;
*) echo lic >"$out" ;;
esac
SH
cat >"$WORK/bin/openssl" <<'SH'
#!/bin/sh
printf '01234567890123456789012345678901'
SH
cat >"$WORK/bin/base64" <<'SH'
#!/bin/sh
cat >/dev/null; printf 'AAAA'
SH
cat >"$WORK/bin/python3" <<'SH'
#!/bin/sh
cat >/dev/null; cp "$3" "$4"
SH
chmod +x "$WORK/swap.sh" "$WORK/kit" "$WORK/bin/"*

# run NAME SWAP(1|"") PLANTED-BINARY|"": sets rc, W, OUT
run() {
	name=$1; swap=$2; planted=$3
	W=$WORK/$name/w; OUT=$W/carry
	mkdir -p "$W/dl" "$W/tools"
	cp "$WORK/serve/checksums.txt" "$WORK/serve/checksums.txt.sig" "$WORK/serve/checksums.txt.pem" "$W/dl/"
	printf '#!/bin/sh\nexit 0\n' >"$W/tools/cosign"; chmod +x "$W/tools/cosign"
	[ -z "$planted" ] || cp "$planted" "$W/dl/keyorix_linux_amd64"
	: >"$WORK/$name/run.log"
	rc=0
	PATH="$WORK/bin:$PATH" AIRGAP_W=$W FAKE_DL=$W/dl EVIL_DIR=$WORK/evil DO_SWAP=$swap SWAP=$WORK/swap.sh \
		SERVE=$WORK/serve KIT=$WORK/kit RUNLOG=$WORK/$name/run.log \
		"$PC" --tag v0.97.0 >"$WORK/$name/out" 2>&1 || rc=$?
}
ran_evil() { grep -q 'ID=evil' "$WORK/$1/run.log"; }
shipped_evil() { grep -q 'evil-binary' "$WORK/$1/w/carry/bundles/good-v0.97.1.tar.gz" "$WORK/$1/w/carry/release/keyorix_linux_amd64" "$WORK/$1/w/carry/release/keyorix-server-airgap_linux_amd64" 2>/dev/null; }

# control: no swap; the good binary runs, the bundle and the carried release hold the good bytes
run control "" ""
if [ "$rc" = 0 ] && grep -q 'ID=good keyorix_linux_amd64' "$WORK/control/run.log" && ! ran_evil control &&
	grep -q 'good-binary keyorix_linux_amd64' "$OUT/bundles/good-v0.97.1.tar.gz" &&
	cmp -s "$OUT/release/keyorix_linux_amd64" "$WORK/good/keyorix_linux_amd64"; then
	ok "control: no swap: the good binary ran and was bundled and carried"
else
	bad "control: rc=$rc (the harness itself is broken)"; sed 's/^/     /' "$WORK/control/out" >&2
fi

# swap right after the hash check and again before the build: the swapped binary must not run or ship
run swap 1 ""
if [ "$rc" = 0 ] && ! ran_evil swap && ! shipped_evil swap &&
	grep -q 'ID=good keyorix_linux_amd64' "$WORK/swap/run.log" &&
	grep -q 'good-binary keyorix_linux_amd64' "$OUT/bundles/good-v0.97.1.tar.gz" &&
	cmp -s "$OUT/release/keyorix_linux_amd64" "$WORK/good/keyorix_linux_amd64"; then
	ok "swap after the hash check: the hashed copy ran, was bundled and carried; the swapped file was ignored"
else
	bad "swap after the hash check: rc=$rc, ran evil=$(ran_evil swap && echo yes || echo no), shipped evil=$(shipped_evil swap && echo yes || echo no)"
	sed 's/^/     /' "$WORK/swap/out" | tail -n 5 >&2
fi

# a binary that does not match the signed list is refused before anything runs
run planted "" "$WORK/evil/keyorix_linux_amd64"
if [ "$rc" != 0 ] && [ ! -s "$WORK/planted/run.log" ]; then
	ok "planted binary that does not match the signed list: refused, nothing ran"
else
	bad "planted binary: rc=$rc, run log has $(wc -l <"$WORK/planted/run.log") line(s)"
fi

if [ "$fail" = 0 ]; then echo "prepare-connected copy selftest: all cases green"; else echo "prepare-connected copy selftest: FAILED"; exit 1; fi
