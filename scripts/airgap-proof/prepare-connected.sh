#!/usr/bin/env bash
# prepare-connected.sh: the CONNECTED half of the air-gap proof (docs/operations/airgap-proof.md).
# Downloads the published release assets, verifies them as docs/operator/verifying-releases.md
# says (cosign signature of checksums.txt first, only then the names it lists, then the checksums), builds the test-keyed binaries
# and the signed test bundles and licenses, and writes everything into ONE new directory, which
# is what you carry across the gap.
#
#   prepare-connected.sh [--tag v0.97.0] [--out DIR] [--with-postgres] [--docs-from REPO_CHECKOUT]
#
# Needs: curl, sha256sum, git, go (the version in go.mod), python3, openssl; with
# --with-postgres also apt-get (it only downloads .deb files, nothing is installed) and dpkg-deb.
# Writes only under --out and $AIRGAP_W (default ~/work/AIRGAP-INSTALL-PROOF-1).
#
# Guarantee: the binaries are hashed as a private copy ($W/verified) and only that copy is run,
# bundled and carried, so a swap of the download directory ($W/dl) after the hash check is not
# shipped. It is not a defence against another process of the same user that controls all of $W.
#
# Why test-keyed binaries: the published v0.97.0 binaries embed NO update or license public key
# (release.yml sets no -X pkg/trust.* flag), so they refuse every bundle and every license.
# To prove the verify/import/install paths we rebuild the same tag with throwaway keys. The
# private keys stay in $W/keys and are never carried. The published binaries are carried too and
# used for everything that does not need a trusted key.
set -euo pipefail

TAG=v0.97.0
W=${AIRGAP_W:-$HOME/work/AIRGAP-INSTALL-PROOF-1}
OUT=$W/carry
WITH_PG=0
DOCS_FROM=
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
while [ $# -gt 0 ]; do
	case $1 in
	--tag) TAG=$2; shift 2 ;;
	--out) OUT=$2; shift 2 ;;
	--with-postgres) WITH_PG=1; shift ;;
	--docs-from) DOCS_FROM=$2; shift 2 ;;
	*) echo "unknown flag $1" >&2; exit 2 ;;
	esac
done
VER=${TAG#v}
REL=https://github.com/keyorixhq/keyorix/releases/download/$TAG
ID=https://github.com/keyorixhq/keyorix/.github/workflows
ISS=https://token.actions.githubusercontent.com
say() { printf '%s prepare-connected: %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

[ ! -e "$OUT" ] || { echo "prepare-connected: $OUT exists; the carry directory must be new and empty" >&2; exit 2; }
mkdir -p "$W"/{dl,tools,keys} "$OUT"/{release,testbin,bundles,licenses}
chmod 700 "$W/keys"

say "1/7 fetch the three checksums files and a pinned cosign, then verify checksums.txt BEFORE trusting any name in it (docs/operator/verifying-releases.md, step 1)"
for f in checksums.txt checksums.txt.sig checksums.txt.pem; do
	[ -s "$W/dl/$f" ] || curl -fsSLo "$W/dl/$f" "$REL/$f"
done
# cosign v3.0.6 linux/amd64, pinned: the value is the one in the release's own cosign_checksums.txt.
# A cached binary is re-checked on every run; a mismatch stops the run and keeps nothing.
COSIGN_URL=https://github.com/sigstore/cosign/releases/download/v3.0.6/cosign-linux-amd64
COSIGN_SHA256=c956e5dfcac53d52bcf058360d579472f0c1d2d9b69f55209e256fe7783f4c74
if [ ! -x "$W/tools/cosign" ]; then
	curl -fsSLo "$W/tools/cosign.part" "$COSIGN_URL"
	if ! printf '%s  %s\n' "$COSIGN_SHA256" "$W/tools/cosign.part" | sha256sum -c - >&2; then
		rm -f "$W/tools/cosign.part"
		echo "prepare-connected: downloaded cosign does not match the pinned SHA-256; removed, nothing run" >&2
		exit 1
	fi
	chmod +x "$W/tools/cosign.part"
	mv "$W/tools/cosign.part" "$W/tools/cosign"
fi
printf '%s  %s\n' "$COSIGN_SHA256" "$W/tools/cosign" | sha256sum -c - >&2 || { echo "prepare-connected: cached cosign does not match the pinned SHA-256" >&2; exit 1; }

say "2/7 verify the signature, download every file the verified checksums.txt lists (names checked: no '/' and no '..'), check each against it"
# verify-signed-checksums.sh reads checksums.txt ONCE into a private copy; the signature check, the
# name list and the digest check all use that copy, and $W/verified/checksums.txt is what step 6 carries.
# It also copies each listed file ONCE into $W/verified and hashes THAT copy: from here on the
# binaries are run, bundled and carried from $V only, never again from $W/dl (a swap of the download
# directory after the hash check must not reach anything we run or ship).
rm -rf "$W/verified"
"$HERE/verify-signed-checksums.sh" --dl "$W/dl" --verified "$W/verified" --cosign "$W/tools/cosign" \
	--identity "$ID/release.yml@refs/tags/$TAG" --issuer "$ISS" --release-url "$REL"
V=$W/verified
chmod 700 "$V/keyorix_linux_amd64"

say "3/7 get the source of the tag"
[ -d "$W/src/.git" ] || git clone -q --depth 1 --branch "$TAG" https://github.com/keyorixhq/keyorix.git "$W/src"
mkdir -p "$W/src/scripts/airgap-proof"
rm -rf "$W/src/scripts/airgap-proof/airgapkit"
cp -r "$HERE/airgapkit" "$W/src/scripts/airgap-proof/airgapkit"

say "4/7 throwaway signing keys (update, license, and a rogue update key that is NOT embedded)"
# keygen requires --valid-until from the release that added it; an older tag's binary rejects the unknown
# flag, so pass it only when that binary's --help lists it. The proof keys are throwaway: far-future expiry.
vu=()
keygen_help=$("$V/keyorix_linux_amd64" trust keygen --help 2>&1 || true)
case $keygen_help in *--valid-until*) vu=(--valid-until 2999-12-31) ;; esac
for spec in update:update-airgap-proof license:license-airgap-proof update:update-rogue; do
	p=${spec%%:*}; k=${spec#*:}
	[ -f "$W/keys/$k.private.pem" ] || "$V/keyorix_linux_amd64" trust keygen --purpose "$p" --key-id "$k" ${vu[@]+"${vu[@]}"} --dir "$W/keys" >/dev/null
done
pub() { openssl pkey -pubin -in "$W/keys/$1.public.pem" -outform DER | tail -c 32 | base64 -w0; }
UPD="update-airgap-proof=$(pub update-airgap-proof)"
LIC="license-airgap-proof=$(pub license-airgap-proof)"
TRUST="-X github.com/keyorixhq/keyorix/pkg/trust.updateKeysB64=$UPD -X github.com/keyorixhq/keyorix/pkg/trust.licenseKeysB64=$LIC"

say "5/7 build the test-keyed CLI and air-gapped server from $TAG (same source, only the embedded keys differ)"
COMMIT=$(git -C "$W/src" rev-parse --short HEAD)
(
	cd "$W/src/cli"
	GOWORK=off go build -ldflags "-X github.com/keyorixhq/keyorix/cli/internal/cliversion.Version=$TAG $TRUST" -o "$OUT/testbin/keyorix" .
)
(
	cd "$W/src"
	go build -tags noaws,noazure,nogcp -ldflags "-X github.com/keyorixhq/keyorix/internal/version.Version=$VER -X github.com/keyorixhq/keyorix/internal/version.Commit=$COMMIT $TRUST" -o "$OUT/testbin/keyorix-server-airgap" ./server
	go build -o "$W/tools/airgapkit" ./scripts/airgap-proof/airgapkit
)

say "6/7 signed test bundles and licenses"
KIT=$W/tools/airgapkit
S=$W/bundle-src
rm -rf "$S"; mkdir -p "$S/bin"
cp "$V/keyorix_linux_amd64" "$V/keyorix-server-airgap_linux_amd64" "$S/bin/"
cp "$V/checksums.txt" "$S/"
# stand-in contents: the real v0.97.0 binaries under a test version number, so the bundle is real data
"$KIT" bundle-build --src "$S" --version v0.97.1 --min-upgrade-from "$TAG" --key-id update-airgap-proof --sign-key "$W/keys/update-airgap-proof.private.pem" --out "$OUT/bundles/good-v0.97.1.tar.gz"
"$KIT" bundle-build --src "$S" --version v0.96.0 --key-id update-airgap-proof --sign-key "$W/keys/update-airgap-proof.private.pem" --out "$OUT/bundles/older-v0.96.0.tar.gz"
"$KIT" bundle-build --src "$S" --version v0.97.1 --key-id update-rogue --sign-key "$W/keys/update-rogue.private.pem" --out "$OUT/bundles/rogue-key-v0.97.1.tar.gz"
python3 -I - "$OUT/bundles/good-v0.97.1.tar.gz" "$OUT/bundles/tampered-v0.97.1.tar.gz" <<'PY'
import gzip, io, sys, tarfile
src, dst = sys.argv[1:3]
out = io.BytesIO()
with tarfile.open(src, "r:gz") as tin, tarfile.open(fileobj=out, mode="w:gz") as tout:
    for m in tin:
        data = tin.extractfile(m).read()
        if m.name == "checksums.txt":  # flip one byte of one pinned component, keep manifest + signature
            data = bytes([data[0] ^ 1]) + data[1:]
        tout.addfile(m, io.BytesIO(data))
open(dst, "wb").write(out.getvalue())
PY
L=$W/keys/license-airgap-proof.private.pem
"$KIT" license-issue --unbound --no-key-end-check --licensee "Airgap Proof Ltd" --plan air-gap --features airgap_updates --days 90 --key-id license-airgap-proof --sign-key "$L" --out "$OUT/licenses/good.lic"
"$KIT" license-issue --unbound --no-key-end-check --licensee "Airgap Proof Ltd" --plan community --features other_feature --days 90 --key-id license-airgap-proof --sign-key "$L" --out "$OUT/licenses/no-feature.lic"
"$KIT" license-issue --unbound --no-key-end-check --licensee "Airgap Proof Ltd" --plan air-gap --features airgap_updates --days -60 --key-id license-airgap-proof --sign-key "$L" --out "$OUT/licenses/expired.lic"
"$KIT" license-issue --unbound --no-key-end-check --licensee "Airgap Proof Ltd" --plan air-gap --features airgap_updates --days 90 --key-id update-rogue --sign-key "$W/keys/update-rogue.private.pem" --out "$OUT/licenses/untrusted-key.lic"
sed 's/^\(.\{8\}\)./\1X/' "$OUT/licenses/good.lic" >"$OUT/licenses/tampered.lic"
chmod 600 "$OUT"/licenses/*.lic

say "7/7 assemble the carry directory"
cp "$V"/* "$OUT/release/"
chmod 644 "$OUT"/release/*
# the docs a stranger reads: the repository's docs and install guides, plus the verify script they name
DOCS_FROM=${DOCS_FROM:-$W/src}
mkdir -p "$OUT/repo-docs/scripts/release"
cp -r "$DOCS_FROM/docs" "$DOCS_FROM/INSTALL-WITH-AI.md" "$DOCS_FROM/QUICK_START.md" "$DOCS_FROM/README.md" "$OUT/repo-docs/"
cp "$DOCS_FROM/scripts/release/verify-release.sh" "$OUT/repo-docs/scripts/release/"
say "docs carried from $DOCS_FROM at $(git -C "$DOCS_FROM" rev-parse HEAD)"
if [ "$WITH_PG" = 1 ]; then
	mkdir -p "$W/pgdebs" "$OUT/pg"
	(
		cd "$W/pgdebs"
		apt-get download postgresql-17 postgresql-client-17 libpq5 libicu76 >/dev/null
		for d in *.deb; do dpkg-deb -x "$d" "$OUT/pg"; done
	)
fi
(cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS)
say "done: carry directory $OUT ($(du -sh "$OUT" | cut -f1)), $(wc -l <"$OUT/SHA256SUMS") files, SHA256SUMS inside"
