#!/bin/sh
# Keyorix CLI installer
# Usage: curl -L https://raw.githubusercontent.com/keyorixhq/keyorix/main/install.sh | sh
#        curl -L https://raw.githubusercontent.com/keyorixhq/keyorix/main/install.sh | sh -s -- --version v0.97.0 --require-signature
#
# Options:
#   --version TAG        install this release (for example v0.97.0) instead of the latest one
#   --require-signature  abort unless cosign is installed and the checksums.txt signature verifies
#                        (without it a missing cosign only prints a warning)
#   -h, --help           show this text
# Environment: KEYORIX_INSTALL_DIR (default /usr/local/bin).
#
# This script is fetched from the main branch: to be sure which installer you run, download it from
# a release tag, or install by hand per SECURITY.md.

set -e

REPO="keyorixhq/keyorix"
BINARY="keyorix"
INSTALL_DIR="${KEYORIX_INSTALL_DIR:-/usr/local/bin}"
HTTPS_PROTO="=https"
VERSION=""
VERSION_GIVEN=0
REQUIRE_SIGNATURE=0

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

info()    { printf "%b→%b %s\n" "$BLUE" "$NC" "$1"; }
success() { printf "%b✓%b %s\n" "$GREEN" "$NC" "$1"; }
error()   { printf "%b✗%b %s\n" "$RED" "$NC" "$1" >&2; exit 1; }

usage() {
    cat <<'USAGE'
Keyorix CLI installer

Usage: install.sh [--version TAG] [--require-signature]
  curl -L https://raw.githubusercontent.com/keyorixhq/keyorix/main/install.sh | sh -s -- --version v0.97.0

  --version TAG        install this release (for example v0.97.0) instead of the latest one
  --require-signature  abort unless cosign is installed and the checksums.txt signature verifies
  -h, --help           show this text

Environment: KEYORIX_INSTALL_DIR (default /usr/local/bin).
USAGE
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version)
            [ $# -ge 2 ] || error "--version needs a release tag, for example: --version v0.97.0"
            VERSION="$2"; VERSION_GIVEN=1; shift 2 ;;
        --version=*) VERSION="${1#--version=}"; VERSION_GIVEN=1; shift ;;
        --require-signature) REQUIRE_SIGNATURE=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) error "Unknown option: $1 (see --help)" ;;
    esac
done

if [ "$VERSION_GIVEN" = 1 ]; then
    case "$VERSION" in v*) ;; *) VERSION="v${VERSION}" ;; esac
    # The tag becomes part of a URL and of the exact cosign identity: accept nothing but a release tag.
    printf '%s\n' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' \
        || error "Invalid --version '${VERSION}': expected a release tag like v0.97.0 or v0.97.0-rc.1"
fi

# Detect OS
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$OS" in
    darwin) OS="darwin" ;;
    linux)  OS="linux" ;;
    *)      error "Unsupported OS: $OS. Only macOS and Linux are supported." ;;
esac

# Detect architecture
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64)  ARCH="amd64" ;;
    aarch64) ARCH="arm64" ;;
    arm64)   ARCH="arm64" ;;
    *)       error "Unsupported architecture: $ARCH." ;;
esac

info "Detected platform: ${OS}/${ARCH}"

# Get the version to install: the one asked for, else the latest release from GitHub
if [ "$VERSION_GIVEN" = 1 ]; then
    LATEST="$VERSION"
    info "Requested version: ${LATEST}"
elif command -v curl >/dev/null 2>&1; then
    info "Fetching latest release..."
    LATEST=$(curl --proto "$HTTPS_PROTO" --tlsv1.2 -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | grep '"tag_name"' | sed 's/.*"tag_name": *"\([^"]*\)".*/\1/') # NOSONAR -- bash:S6506 false positive: --proto "$HTTPS_PROTO" --tlsv1.2 enforces HTTPS; redirect-following is required for GitHub API
elif command -v wget >/dev/null 2>&1; then
    info "Fetching latest release..."
    LATEST=$(wget -qO- "https://api.github.com/repos/${REPO}/releases/latest" | grep '"tag_name"' | sed 's/.*"tag_name": *"\([^"]*\)".*/\1/') # NOSONAR -- wget lacks --https-only on BusyBox; URL is already https://
else
    error "curl or wget is required to install Keyorix."
fi

if [ -z "$LATEST" ]; then
    error "Could not determine latest version. Check https://github.com/${REPO}/releases"
fi

info "Installing version: ${LATEST}"

# Download URL — release assets are named with underscores (keyorix_linux_amd64).
BINARY_NAME="${BINARY}_${OS}_${ARCH}"
DOWNLOAD_URL="https://github.com/${REPO}/releases/download/${LATEST}/${BINARY_NAME}"

# Download binary
TMP_DIR="$(mktemp -d)"
TMP_BIN="${TMP_DIR}/${BINARY}"

info "Downloading ${BINARY_NAME}..."
if command -v curl >/dev/null 2>&1; then
    curl --proto "$HTTPS_PROTO" --tlsv1.2 -fsSL "$DOWNLOAD_URL" -o "$TMP_BIN" || error "Download failed. Check https://github.com/${REPO}/releases/${LATEST}" # NOSONAR -- bash:S6506 false positive: --proto "$HTTPS_PROTO" --tlsv1.2 enforces HTTPS; redirect-following is required for GitHub release CDN
else
    wget -qO "$TMP_BIN" "$DOWNLOAD_URL" || error "Download failed. Check https://github.com/${REPO}/releases/${LATEST}" # NOSONAR -- wget lacks --https-only on BusyBox; URL is already https://
fi

# SC-014: Verify checksums.txt supply-chain integrity with cosign before trusting
# its contents.  checksums.txt is keylessly signed in CI (see SECURITY.md); a
# tampered checksums.txt would otherwise let an attacker substitute any binary
# while still passing the SHA-256 check below.
info "Downloading checksums.txt..."
CHECKSUMS_BASE="https://github.com/${REPO}/releases/download/${LATEST}"
TMP_CHECKSUMS="${TMP_DIR}/checksums.txt"
TMP_CHECKSUMS_PEM="${TMP_DIR}/checksums.txt.pem"
TMP_CHECKSUMS_SIG="${TMP_DIR}/checksums.txt.sig"
if command -v curl >/dev/null 2>&1; then
    curl --proto "$HTTPS_PROTO" --tlsv1.2 -fsSL "${CHECKSUMS_BASE}/checksums.txt" -o "$TMP_CHECKSUMS" || error "Failed to download checksums.txt" # NOSONAR -- bash:S6506 false positive: --proto "$HTTPS_PROTO" --tlsv1.2 enforces HTTPS; redirect-following is required for GitHub release CDN
else
    wget -qO "$TMP_CHECKSUMS" "${CHECKSUMS_BASE}/checksums.txt" || error "Failed to download checksums.txt" # NOSONAR -- wget lacks --https-only on BusyBox; URL is already https://
fi

# checksums.txt is read ONCE, here, into CHECKSUMS_DATA. The signature is checked over a file written
# from exactly these bytes and the digest below is looked up in exactly these bytes: the downloaded file
# is never opened again, so a file swapped after the signature check (A-B-A, #5536) is never used.
# (The trailing "x" keeps the final newline, which command substitution would drop.)
CHECKSUMS_DATA=$(cat "$TMP_CHECKSUMS" && echo x) || error "Could not read checksums.txt"
CHECKSUMS_DATA=${CHECKSUMS_DATA%x}
TMP_CHECKSUMS_VERIFIED="${TMP_DIR}/checksums.txt.verified"
(umask 077 && printf '%s' "$CHECKSUMS_DATA" >"$TMP_CHECKSUMS_VERIFIED") || error "Could not write the private copy of checksums.txt"

# Verify checksums.txt with cosign (fail hard if cosign is present but verification fails).
# SC-014 / SC-R124-001: when cosign is installed, .pem/.sig artifact downloads are
# mandatory and hard-fail on any error — a download failure must NOT be silently
# treated as "not published" since an attacker can force failures while serving a
# tampered checksums.txt, downgrading verification without cosign exiting non-zero.
# The exact identity of the release workflow run for THIS tag (not a regexp): a signature made by a
# run of release.yml from any other branch or tag must not satisfy the check.
COSIGN_IDENTITY="https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${LATEST}"
if command -v cosign >/dev/null 2>&1; then
    if command -v curl >/dev/null 2>&1; then
        curl --proto "$HTTPS_PROTO" --tlsv1.2 -fsSL "${CHECKSUMS_BASE}/checksums.txt.pem" -o "$TMP_CHECKSUMS_PEM" \
            || error "cosign: checksums.txt.pem download failed — aborting (supply-chain integrity check; see SECURITY.md)" # NOSONAR -- bash:S6506 false positive
        curl --proto "$HTTPS_PROTO" --tlsv1.2 -fsSL "${CHECKSUMS_BASE}/checksums.txt.sig" -o "$TMP_CHECKSUMS_SIG" \
            || error "cosign: checksums.txt.sig download failed — aborting (supply-chain integrity check; see SECURITY.md)" # NOSONAR -- bash:S6506 false positive
    else
        wget -qO "$TMP_CHECKSUMS_PEM" "${CHECKSUMS_BASE}/checksums.txt.pem" || error "cosign: checksums.txt.pem download failed — aborting (supply-chain integrity check; see SECURITY.md)" # NOSONAR -- wget lacks --https-only on BusyBox; URL is already https://
        wget -qO "$TMP_CHECKSUMS_SIG" "${CHECKSUMS_BASE}/checksums.txt.sig" || error "cosign: checksums.txt.sig download failed — aborting (supply-chain integrity check; see SECURITY.md)" # NOSONAR -- wget lacks --https-only on BusyBox; URL is already https://
    fi
    cosign verify-blob \
        --certificate "$TMP_CHECKSUMS_PEM" \
        --signature   "$TMP_CHECKSUMS_SIG" \
        --certificate-identity "$COSIGN_IDENTITY" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        "$TMP_CHECKSUMS_VERIFIED" || error "cosign: checksums.txt signature verification FAILED — aborting (supply-chain integrity check)"
    success "checksums.txt cosign signature verified"
elif [ "$REQUIRE_SIGNATURE" = 1 ]; then
    error "--require-signature: cosign is not installed, so the checksums.txt signature cannot be verified — aborting. Install cosign (https://docs.sigstore.dev/) and re-run."
else
    printf "%bWARNING:%b cosign is not installed — checksums.txt signature not verified.\n" "$RED" "$NC" >&2
    printf "  To verify supply-chain integrity, install cosign (https://docs.sigstore.dev/)\n" >&2
    printf "  and re-run (add --require-signature to make this an error), or verify manually per SECURITY.md.\n" >&2
fi

# Verify SHA-256 checksum of the downloaded binary against the (now-verified) checksums.txt.
# Both "no matching entry for this platform" and "no sha256 tool available" used
# to only log an informational line and proceed to install the binary anyway —
# that fails OPEN exactly where entrypoint.sh's own pinned-install path (see its
# install_cli comment) is deliberate about failing CLOSED, since a missing
# checksum entry (naming drift, partial publish) or a missing hash tool leaves
# no other integrity signal for this download. Abort instead in both cases.
info "Verifying checksum..."
EXPECTED=$(printf '%s' "$CHECKSUMS_DATA" | awk -v n="$BINARY_NAME" '$2==n {print $1}')

if [ -z "$EXPECTED" ]; then
    error "No checksum published for ${BINARY_NAME} in checksums.txt; refusing to install an unverified binary. Check https://github.com/${REPO}/releases/${LATEST}"
fi

if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL=$(sha256sum "$TMP_BIN" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
    ACTUAL=$(shasum -a 256 "$TMP_BIN" | awk '{print $1}')
else
    error "No sha256sum or shasum tool found; cannot verify the downloaded binary's checksum — refusing to install unverified. Install coreutils (sha256sum) or perl (shasum) and re-run."
fi

if [ "$ACTUAL" != "$EXPECTED" ]; then
    error "Checksum mismatch for ${BINARY_NAME}: expected ${EXPECTED}, got ${ACTUAL}. Aborting."
fi
success "Checksum verified"

# Make executable
chmod +x "$TMP_BIN"

# Verify it runs
if ! "$TMP_BIN" --version >/dev/null 2>&1; then
    error "Downloaded binary failed to run. Please report this at https://github.com/${REPO}/issues"
fi

# Install
if [ -w "$INSTALL_DIR" ]; then
    mv "$TMP_BIN" "${INSTALL_DIR}/${BINARY}"
else
    info "Installing to ${INSTALL_DIR} (requires sudo)..."
    sudo mv "$TMP_BIN" "${INSTALL_DIR}/${BINARY}"
fi

rm -rf "$TMP_DIR"

success "Keyorix ${LATEST} installed to ${INSTALL_DIR}/${BINARY}"
echo ""
echo "  Get started:"
echo "  keyorix login --server https://your-server --username admin" # NOSONAR -- documentation string, not a network connection
echo "  keyorix secret list"
echo ""
echo "  Docs: https://github.com/${REPO}"
