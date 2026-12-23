#!/usr/bin/env bash
# scripts/tls-matrix/browser/setup.sh -- builds the private toolchain of the Chromium and
# Firefox rows of scripts/tls-matrix/run.sh. Debian/Ubuntu x86_64 only (the e2e VM is
# Debian 13); needs node + npm and network. It needs NO root and changes nothing outside
# its directory: nothing is installed into the system, no trust store is touched.
#
#   $TLS_MATRIX_TOOLS (default <repo>/.scratch/tls-matrix-tools)
#     pw/        playwright-core (version pinned in package.json)
#     browsers/  Playwright's Chromium and Firefox (PLAYWRIGHT_BROWSERS_PATH)
#     nss/root/  certutil from libnss3-tools, extracted with dpkg-deb -x (no dpkg -i)
#     libs/root/ the GTK libraries Firefox needs and a minimal Debian lacks, same way
#
# Idempotent: rerun it and it only fetches what is missing. Delete the directory to undo.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../.." && pwd)"
TOOLS="${TLS_MATRIX_TOOLS:-$REPO_ROOT/.scratch/tls-matrix-tools}"
log() { echo "[tls-matrix-setup] $1" >&2; }
fail() { echo "[tls-matrix-setup] FAILED: $*" >&2; exit 2; }
command -v node >/dev/null && command -v npm >/dev/null || fail "node and npm are required"
command -v apt-get >/dev/null && command -v dpkg-deb >/dev/null || fail "apt-get and dpkg-deb are required (Debian/Ubuntu); on another OS install certutil and the browsers by hand"
mkdir -p "$TOOLS/pw" "$TOOLS/browsers" "$TOOLS/nss/debs" "$TOOLS/libs/debs"
log "toolchain directory: $TOOLS"

# 1. playwright-core at the pinned version
if [ ! -d "$TOOLS/pw/node_modules/playwright-core" ]; then
    log "npm ci playwright-core"
    cp "$HERE/package.json" "$HERE/package-lock.json" "$TOOLS/pw/"
    (cd "$TOOLS/pw" && npm ci --no-audit --no-fund >/dev/null) || fail "npm ci failed"
fi

# 2. the browsers (Playwright's own builds; the install step only downloads)
if ! ls -d "$TOOLS"/browsers/chromium-* >/dev/null 2>&1 || ! ls -d "$TOOLS"/browsers/firefox-* >/dev/null 2>&1; then
    log "downloading Chromium and Firefox"
    # exit status ignored: the host-dependency check at its end fails on a minimal host
    # for the libraries step 4 provides; the downloads are verified right below
    (cd "$TOOLS/pw" && PLAYWRIGHT_BROWSERS_PATH="$TOOLS/browsers" node node_modules/playwright-core/cli.js install chromium firefox) >/dev/null 2>&1 || true
fi
ls -d "$TOOLS"/browsers/chromium-* "$TOOLS"/browsers/firefox-* >/dev/null || fail "the browser download did not complete"

# 3 and 4. extract packages without installing them
fetch_debs() { # <dir> <package>...
    local dir="$1"; shift
    (cd "$dir/debs" && apt-get download "$@" >/dev/null) || fail "apt-get download $* failed"
    local d
    for d in "$dir"/debs/*.deb; do dpkg-deb -x "$d" "$dir/root"; done
}
if [ ! -x "$TOOLS/nss/root/usr/bin/certutil" ]; then
    log "fetching certutil (libnss3-tools)"
    fetch_debs "$TOOLS/nss" libnss3-tools
fi
if [ ! -d "$TOOLS/libs/root/usr/lib" ]; then
    log "fetching the GTK libraries Firefox needs"
    fetch_debs "$TOOLS/libs" libgtk-3-0t64 libpangocairo-1.0-0 libcairo-gobject2 libgdk-pixbuf-2.0-0 libxcursor1 \
        libxinerama1 libcloudproviders0 libepoxy0 libjpeg62-turbo libpangoft2-1.0-0 libwayland-client0 libwayland-cursor0 libwayland-egl1
fi

# 5. prove it: both browsers start with this toolchain
export TLS_MATRIX_TOOLS="$TOOLS" TLS_MATRIX_PROFILES="$TOOLS/profiles"
for b in chromium firefox; do
    v="$(node "$HERE/verify-browser.mjs" "$b" --version)" || fail "$b does not start: $v"
    log "ok: $v"
done
