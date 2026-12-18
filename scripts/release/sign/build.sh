#!/bin/sh
# build.sh -- build keyorix-sign, the offline signing tool (scripts/release/sign/main.go), from
# this checkout, on a connected machine, for the trust-key custodian
# (docs/operations/trust-key-custody.md, "Signing").
#
#   scripts/release/sign/build.sh OUT [GOOS GOARCH]
#
# Refuses unless the checkout is clean (no tracked change, no untracked file) and
# deploy/trust/update.pub and license.pub are tracked and pass the release gate
# (scripts/release/trust-keys.sh spec --release, then check), the same as `make release`. It
# embeds the two lists into pkg/trust (what keyorix and keyorix-server trust) and into the tool's
# own copy, and builds a static binary (CGO_ENABLED=0, -trimpath, no build id) for GOOS/GOARCH
# (default: this machine). It then reads the commit and the clean flag back from OUT and prints
# the commit, the Go version and the SHA-256 of OUT for the custodian's paper record. The same
# commit, Go version and target give the same SHA-256, so a second build can confirm the first.
#
# Exit: 0 built | 1 refused or failed (reason on stderr) | 2 usage.
set -eu

say() { printf 'build.sh: %s\n' "$*" >&2; }
die() { say "refused: $*"; exit 1; }

[ $# -eq 1 ] || [ $# -eq 3 ] || { say "usage: scripts/release/sign/build.sh OUT [GOOS GOARCH]"; exit 2; }
out=$1
case $out in /*) ;; *) out=$(pwd)/$out ;; esac
[ ! -e "$out" ] || die "$out exists: choose a new OUT"
if [ $# -eq 3 ]; then GOOS=$2 GOARCH=$3; export GOOS GOARCH; fi

root=$(git rev-parse --show-toplevel) || die "not inside a git checkout"
cd "$root"

say "checking that the checkout is clean ..."
dirty=$(git status --porcelain --untracked-files=all)
[ -z "$dirty" ] || die "the checkout has uncommitted or untracked files (git status --porcelain):
$dirty"
commit=$(git rev-parse HEAD)

for f in deploy/trust/update.pub deploy/trust/license.pub; do
  git ls-files --error-unmatch "$f" >/dev/null 2>&1 || die "$f is not committed at $commit: commit the public key lines first"
done

say "checking the committed key lines with the release gate ..."
upd=$(sh scripts/release/trust-keys.sh spec --release deploy/trust/update.pub) || die "deploy/trust/update.pub fails trust-keys.sh spec --release"
lic=$(sh scripts/release/trust-keys.sh spec --release deploy/trust/license.pub) || die "deploy/trust/license.pub fails trust-keys.sh spec --release"
sh scripts/release/trust-keys.sh check "$upd" deploy/trust/update.pub "$lic" deploy/trust/license.pub >&2 ||
  die "the committed key lines fail the release gate (scripts/release/trust-keys.sh check)"

say "building $out (commit $commit, $(go env GOOS)/$(go env GOARCH)) ..."
trust=github.com/keyorixhq/keyorix/pkg/trust
CGO_ENABLED=0 go build -trimpath -buildvcs=true \
  -ldflags "-s -w -buildid= -X $trust.updateKeysB64=$upd -X $trust.licenseKeysB64=$lic -X main.updateSpec=$upd -X main.licenseSpec=$lic" \
  -o "$out" ./scripts/release/sign

info=$(go version -m "$out")
printf '%s\n' "$info" | grep -q "vcs.revision=$commit\$" || { rm -f "$out"; die "$out does not record commit $commit"; }
printf '%s\n' "$info" | grep -q 'vcs.modified=false$' || { rm -f "$out"; die "$out records a modified checkout"; }

if command -v sha256sum >/dev/null 2>&1; then sum=$(sha256sum "$out" | cut -d' ' -f1); else sum=$(shasum -a 256 "$out" | cut -d' ' -f1); fi
say "done. Write these on paper; check the SHA-256 again on the offline machine before the first run:"
printf 'keyorix-sign\t%s\ncommit\t%s\ngo\t%s\ntarget\t%s/%s\nsha256\t%s\n' "$out" "$commit" "$(go env GOVERSION)" "$(go env GOOS)" "$(go env GOARCH)" "$sum"
