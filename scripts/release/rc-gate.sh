#!/usr/bin/env bash
# rc-gate.sh -- the release-candidate gate: one command that proves a RELEASED candidate can be
# upgraded to from the previous release and rolled back by restore, on SQLite and PostgreSQL.
#
#   scripts/release/rc-gate.sh [options] --probes DIR CANDIDATE-TAG [PREVIOUS-TAG]     e.g. v0.97.0-rc.1
#   scripts/release/rc-gate.sh --check-result FILE [--allow-skip] [--checksums FILE] [--commit SHA] [--probes DIR] [CANDIDATE-TAG]
#
# What it does (cosign is checked first; it stops before the drills if a step before them fails):
#   1. download     both tags' host-platform server and CLI binaries and checksums.txt (+ .sig/.pem),
#                   and every other asset of the candidate (verify-release.sh wants the full set),
#                   into OUT/<tag>/. A file already there is reused, never trusted: step 2 and 3
#                   hash it. --refresh downloads again.
#   2. verify-release   scripts/release/verify-release.sh against the candidate with --assets-dir.
#   3. previous.checksum  the previous server and CLI binaries hashed against the previous
#                   checksums.txt (the signature of the previous release is NOT checked here).
#   4. trust.readback  (T-17) scripts/release/binary-readback.sh keys on the candidate's CLI and server
#                   against deploy/trust of this checkout: each binary embeds exactly the committed
#                   update and license lists, and the CLI trusts every update key for update only and
#                   every license key for license only (asked by behaviour; a server binary has no
#                   offline verify command, so for it only the two lists are compared).
#      trust.probe  (T-01) binary-readback.sh probes: the candidate's CLI verifies one probe per
#                   committed key, active and standby, signed at the key ceremony with the private
#                   key (<update-id>.bundle, <license-id>.token in --probes DIR). This is what proves
#                   the committed public keys are the halves of the private keys. Without --probes, a
#                   missing or failing probe, a probe under the wrong purpose or an expired key, the
#                   leg is FAIL, never SKIP. Both trust legs run only after steps 2 and 3 passed (the
#                   downloaded CLI is executed); otherwise they are FAIL "not run".
#   5. four drill legs with DRILL_OLD_SERVER_BIN = previous release server, DRILL_SERVER_BIN and
#      DRILL_CLI_BIN = the candidate's release binaries:
#        upgrade.sqlite  upgrade.postgres        scripts/drills/upgrade.sh (downgrade probe and
#                                                restore-as-rollback included; the old binary must be
#                                                refused: for a patch release that shares the previous
#                                                release's schema epoch export DRILL_OLD_MAY_START=1)
#        backup-restore.sqlite  backup-restore.postgres   scripts/drills/backup-restore.sh
#
#   6. cosign       cosign >= 3 must be installed: without it the image and chart signatures cannot be
#                   checked, which is a FAIL of the gate (leg `cosign`), not a quiet SKIP.
#   7. airgap.server  the candidate's keyorix-server-airgap_<platform> binary, the one an air-gapped
#                   customer installs, is run inside a network namespace that has only loopback: it
#                   starts (--version, and /health answers), it refuses a config asking for ACME
#                   certificates and one asking for a cloud KMS (exit 78, the error text), and the
#                   kernel's no-route counters (Ip/Ip6 OutNoRoutes) do not move while it runs. The
#                   counters are first shown to move for a deliberate dial-out, so a blind witness is
#                   a FAIL. Needs Linux, `unshare` and `ip`; unprivileged user namespaces (or root).
#   8. binaries     the SHA-256 of every binary drilled is recorded before the drills and compared
#                   again after them (`# binary` lines).
#
# Output: one "PASS|FAIL|SKIP  <leg>  <detail>" line per leg on stdout, progress on stderr, and the
# same legs as TSV in OUT/rc-gate-result.tsv (comment lines start with #; columns leg, status,
# detail). Every drill log is OUT/legs/<leg>.log.
#
# Exit: 0 no FAIL (and, with --strict, no SKIP either), 1 at least one FAIL, 2 no FAIL but a SKIP
# under --strict, 3 usage or missing tool. A SKIP always names its reason in the detail column.
# --check-result re-reads a TSV and exits 0 only if it names every leg, has no FAIL and no SKIP
# (--allow-skip tolerates SKIP): that is what the release checklist asks for before a final tag.
# The result records the SHA-256 of deploy/trust/update.pub and license.pub (`# trust-keys`) and one
# `# probe` row per verified probe (purpose, key id, SHA-256, file); --check-result refuses a result
# without them, and with --probes DIR one whose probe files differ from those in DIR.
# What a green result proves about the keys: the candidate binaries embed the committed lists, the
# CLI uses each for its own purpose, and the private half of every committed key signed a probe the
# candidate CLI accepts. What it cannot prove: who holds the private keys or how they are kept, that
# a key is not also known to someone else, the purpose mapping inside the server binary (no offline
# verify there), or anything about binaries other than this platform's CLI and server.
# A result also says what it was made with, so it cannot lie about it: `# hooks` lists every test
# hook that was set with its value (`none` for a real run) and `# checksums-sha256` is the SHA-256 of
# the candidate's checksums.txt. --check-result refuses a result with any hook, without either line,
# and (--checksums FILE, the published checksums.txt) with a different checksum.
# It also records `# commit` (the checked-out commit the drills and verify-release.sh came from) and
# `# worktree` (clean or modified), and one `# binary` line per drilled binary. --check-result
# refuses: a platform other than linux_amd64 (a run on the Mac drills no binary a customer runs), a
# missing or malformed commit, a modified worktree, a missing binary line, a commit different from
# --commit SHA, and (--checksums FILE) a recorded binary hash that is not the published one.
# This is a plain-text result: it records what a run says it did, it does not prove the run happened
# (nothing signs it; see the checklist for what that leaves to the person signing off).
#
# PostgreSQL legs need RC_GATE_PG_DSN_DIR: a directory holding dsn1.txt .. dsn4.txt, each a
# postgres://user:password@host:port/db URL of its own EMPTY database (the drills never create or
# drop a database; `kpg dsn <name>` or CREATE DATABASE, one per file). upgrade uses dsn1,
# backup-restore uses dsn2 (source), dsn3 (restore target) and dsn4 (tamper leg; without it that
# leg says SKIP inside the drill). Without the directory the PostgreSQL legs are SKIP.
#
# --cli-bin FILE (RC_GATE_CLI_BIN): drive the drills with this CLI instead of the candidate's own
# release CLI. Needed only when the candidate is OLDER than the drills in this checkout (the drills
# pass the password through KEYORIX_PASSWORD, which the v0.96.3 CLI does not read). The servers stay
# the released binaries. The result records `# cli-override` and --check-result refuses it.
#
# Environment: RC_GATE_PG_DSN_DIR, RC_GATE_PLATFORM (default: this host, e.g. linux_amd64; a value
# that differs from the host counts as a hook),
# RC_GATE_VERIFY_ARGS (extra verify-release.sh arguments, e.g. "--skip-images --skip-charts"; the gate
# always passes --require-bundle itself for a candidate after v0.97.0, whatever this holds),
# RC_GATE_REPO (default keyorixhq/keyorix), GITHUB_TOKEN (API rate limit only), RC_GATE_CURL_TIMEOUT
# (seconds per download). Test hooks used by rc-gate-selftest.sh: RC_GATE_ASSET_BASE (a directory
# laid out <base>/<tag>/<asset>, or an https base URL), RC_GATE_RELEASES_JSON, RC_GATE_VERIFY_SCRIPT,
# RC_GATE_DRILLS_DIR, RC_GATE_API_BASE, RC_GATE_AIRGAP_NETNS=none (run the airgap.server leg
# without the network namespace, so no egress is measured), RC_GATE_AIRGAP_PORT, RC_GATE_READBACK_SCRIPT,
# RC_GATE_TRUST_DIR (key files instead of deploy/trust), RC_GATE_AIRGAP_REFUSE_SECS (seconds a refusing binary is given to exit, default 30; the selftest shortens it); RC_GATE_VERIFY_ARGS, a non-default
# RC_GATE_REPO, RC_GATE_AIRGAP_NETNS, RC_GATE_READBACK_SCRIPT and RC_GATE_TRUST_DIR count as hooks
# too: a result made with any of them is not eligible for sign-off.
set -u -o pipefail
export LC_ALL=C

SELF_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SELF=$SELF_DIR/$(basename "${BASH_SOURCE[0]}")
REPO_ROOT=$(cd "$SELF_DIR/../.." && pwd)
REPO=${RC_GATE_REPO:-keyorixhq/keyorix}
VERIFY=${RC_GATE_VERIFY_SCRIPT:-$SELF_DIR/verify-release.sh}
DRILLS=${RC_GATE_DRILLS_DIR:-$REPO_ROOT/scripts/drills}
READBACK=${RC_GATE_READBACK_SCRIPT:-$SELF_DIR/binary-readback.sh}
TRUST_DIR=${RC_GATE_TRUST_DIR:-$REPO_ROOT/deploy/trust}
ASSET_BASE=${RC_GATE_ASSET_BASE:-https://github.com/$REPO/releases/download}
API_BASE=${RC_GATE_API_BASE:-https://api.github.com}
CURL_TIMEOUT=${RC_GATE_CURL_TIMEOUT:-900}

REFRESH=0
CLI_OVERRIDE=${RC_GATE_CLI_BIN:-}
STRICT=0
ALLOW_SKIP=0
OUT=""
TSV=""
CAND=""
PREV=""
CHECK_FILE=""
CHECKSUMS_FILE=""
COMMIT_WANT=""
BIN_LIST=""
PROBES_DIR=""
N_PASS=0
N_FAIL=0
N_SKIP=0
GATE_BLOCK=""

usage() {
  sed -n '2,/^set -u/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'
}

log() { printf '%s\n' "$*" >&2; }
die() { printf 'rc-gate: %s\n' "$*" >&2; exit 3; }
have() { command -v "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------- result lines
emit() { # LEG STATUS DETAIL
  local detail
  detail=$(printf '%s' "$3" | tr '\t\n' '  ')
  case $2 in
    PASS) N_PASS=$((N_PASS + 1)) ;;
    FAIL) N_FAIL=$((N_FAIL + 1)) ;;
    SKIP) N_SKIP=$((N_SKIP + 1)) ;;
  esac
  printf '%-4s  %-26s %s\n' "$2" "$1" "$detail"
  printf '%s\t%s\t%s\n' "$1" "$2" "$detail" >>"$TSV"
}

# ------------------------------------------------------------------- platform
detect_platform() { # the platform of THIS host, never the override
  local os arch
  case $(uname -s) in
    Darwin) os=darwin ;;
    Linux) os=linux ;;
    *) return 1 ;;
  esac
  case $(uname -m) in
    arm64 | aarch64) arch=arm64 ;;
    x86_64 | amd64) arch=amd64 ;;
    *) return 1 ;;
  esac
  printf '%s_%s\n' "$os" "$arch"
}

host_platform() {
  if [ -n "${RC_GATE_PLATFORM:-}" ]; then printf '%s\n' "$RC_GATE_PLATFORM"; return; fi
  detect_platform
}

sha256_of() { # FILE -> hex
  if have sha256sum; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# hooks_in_use: "NAME=value; ..." for every test hook set in this environment, "none" otherwise
hooks_in_use() {
  local out="" n v
  for n in RC_GATE_ASSET_BASE RC_GATE_API_BASE RC_GATE_RELEASES_JSON RC_GATE_VERIFY_SCRIPT RC_GATE_DRILLS_DIR RC_GATE_VERIFY_ARGS RC_GATE_READBACK_SCRIPT RC_GATE_TRUST_DIR RC_GATE_AIRGAP_REFUSE_SECS; do
    v=${!n:-}
    [ -n "$v" ] && out="$out${out:+; }$n=$v"
  done
  [ "$REPO" = keyorixhq/keyorix ] || out="$out${out:+; }RC_GATE_REPO=$REPO"
  v=${RC_GATE_AIRGAP_NETNS:-}
  [ -z "$v" ] || out="$out${out:+; }RC_GATE_AIRGAP_NETNS=$v"
  # RC_GATE_PLATFORM naming the platform this host really is changes nothing; any other value
  # runs (or pretends to run) binaries of a platform the host is not
  v=${RC_GATE_PLATFORM:-}
  if [ -n "$v" ] && [ "$v" != "$(detect_platform || true)" ]; then out="$out${out:+; }RC_GATE_PLATFORM=$v"; fi
  printf '%s\n' "${out:-none}" | tr '\t\n' '  '
}

# ------------------------------------------------------------- previous release
# semver_lt A B: both X.Y.Z (no v, no pre-release); true if A < B
semver_lt() {
  local a1 a2 a3 b1 b2 b3
  IFS=. read -r a1 a2 a3 <<<"$1"
  IFS=. read -r b1 b2 b3 <<<"$2"
  [ "$a1" -lt "$b1" ] && return 0
  [ "$a1" -gt "$b1" ] && return 1
  [ "$a2" -lt "$b2" ] && return 0
  [ "$a2" -gt "$b2" ] && return 1
  [ "$a3" -lt "$b3" ]
}

# pick_previous CANDIDATE RELEASES-JSON: the newest published FINAL release (no draft, no
# pre-release) whose version is below the candidate's X.Y.Z core. A candidate v0.97.0-rc.2 therefore
# upgrades from v0.96.3, not from v0.97.0-rc.1: the question is what customers run today.
pick_previous() {
  local core=${1#v} t sorted
  core=${core%%-*}
  sorted=$(jq -r '.[] | select((.draft | not) and (.prerelease | not)) | .tag_name' "$2" |
    grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sed 's/^v//' | sort -t. -k1,1nr -k2,2nr -k3,3nr) || true
  while IFS= read -r t; do
    [ -n "$t" ] || continue
    if semver_lt "$t" "$core"; then printf 'v%s\n' "$t"; return 0; fi
  done <<EOF
$sorted
EOF
  return 1
}

releases_json() { # OUT -> the releases of $REPO, newest first
  if [ -n "${RC_GATE_RELEASES_JSON:-}" ]; then cp "$RC_GATE_RELEASES_JSON" "$1"; return; fi
  local tok=${GITHUB_TOKEN:-${GH_TOKEN:-}} code
  if [ -n "$tok" ]; then
    code=$(printf 'header = "Authorization: Bearer %s"\n' "$tok" |
      curl -K - -sS --proto '=https' -m 60 -o "$1" -w '%{http_code}' -H 'Accept: application/vnd.github+json' "$API_BASE/repos/$REPO/releases?per_page=100") || return 1
  else
    code=$(curl -sS --proto '=https' -m 60 -o "$1" -w '%{http_code}' -H 'Accept: application/vnd.github+json' "$API_BASE/repos/$REPO/releases?per_page=100") || return 1
  fi
  [ "$code" = 200 ]
}

# ------------------------------------------------------------------- download
# fetch_asset TAG NAME DIR: put the release asset NAME of TAG into DIR (0 = now present).
# ASSET_BASE is a directory laid out <base>/<tag>/<name> (fixtures, an air-gap transfer) or an
# https URL. A file already in DIR is kept unless --refresh; the transfer goes to a .part file, so a
# partial file never looks complete.
fetch_asset() {
  local tag=$1 name=$2 dir=$3
  [[ $name =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { log "  refusing asset name '$name'"; return 1; }
  mkdir -p "$dir" || return 1
  if [ -f "$dir/$name" ] && [ "$REFRESH" = 0 ]; then return 0; fi
  rm -f "$dir/$name.part"
  case $ASSET_BASE in
    https://*)
      log "  download $tag/$name"
      curl -fsSL --retry 2 --retry-delay 2 -m "$CURL_TIMEOUT" --proto '=https' -o "$dir/$name.part" "$ASSET_BASE/$tag/$name" || { rm -f "$dir/$name.part"; return 1; }
      ;;
    *)
      log "  copy $tag/$name from $ASSET_BASE"
      cp "$ASSET_BASE/$tag/$name" "$dir/$name.part" 2>/dev/null || { rm -f "$dir/$name.part"; return 1; }
      ;;
  esac
  mv "$dir/$name.part" "$dir/$name"
}

# check_sum DIR NAME: sha256 of DIR/NAME against DIR/checksums.txt (0 = equal)
check_sum() {
  local want got
  want=$(awk -v n="$2" '$2 == n { print $1 }' "$1/checksums.txt")
  [ -n "$want" ] || return 1
  got=$(sha256_of "$1/$2")
  [ "$got" = "$want" ]
}

download_candidate() { # -> 0 when every asset named in checksums.txt, plus the signature files, is present
  local dir=$OUT/$CAND n bad=0 count=0 extra=0
  fetch_asset "$CAND" checksums.txt "$dir" || { DL_ERR="checksums.txt of $CAND not available from $ASSET_BASE (is the tag released?)"; return 1; }
  for n in checksums.txt.sig checksums.txt.pem; do
    fetch_asset "$CAND" "$n" "$dir" || { DL_ERR="$n of $CAND not available"; return 1; }
  done
  # the Sigstore bundle is written after checksums.txt, so checksums.txt does not list it; verify-release.sh
  # --require-bundle reads it from this directory. A missing bundle is not a download error: the verify-release
  # leg FAILs on it (release.signature.bundle) and names it
  if candidate_needs_bundle "$CAND"; then
    if fetch_asset "$CAND" checksums.txt.sigstore.json "$dir"; then extra=1; else log "  $CAND has no checksums.txt.sigstore.json: verify-release.sh --require-bundle will FAIL on it"; fi
  fi
  while IFS= read -r n; do
    [ -n "$n" ] || continue
    count=$((count + 1))
    fetch_asset "$CAND" "$n" "$dir" || { bad=$((bad + 1)); DL_ERR="$n of $CAND not available"; }
  done <<EOF
$(awk '{ print $2 }' "$dir/checksums.txt")
EOF
  [ "$bad" = 0 ] && DL_N=$((count + 3 + extra)) # the listed files, checksums.txt, .sig, .pem and (after v0.97.0) the bundle
}

download_previous() {
  local dir=$OUT/$PREV n
  for n in checksums.txt checksums.txt.sig checksums.txt.pem "keyorix-server_$PLATFORM" "keyorix_$PLATFORM"; do
    fetch_asset "$PREV" "$n" "$dir" || { DL_ERR="$n of $PREV not available from $ASSET_BASE"; return 1; }
  done
}

# ----------------------------------------------------------------------- cosign
COSIGN_MIN_MAJOR=3

# cosign_leg: sign-off needs cosign >= 3. verify-release.sh only SKIPs the image and chart signature
# checks without it, and a SKIP can be read as "nothing was wrong"; here it is a FAIL of its own leg.
cosign_leg() {
  local ver major
  if ! have cosign; then
    emit cosign FAIL "cosign is not installed: sign-off needs cosign >= $COSIGN_MIN_MAJOR to check the image and chart signatures (verify-release.sh would only SKIP them). Install cosign $COSIGN_MIN_MAJOR or newer and rerun"
    return
  fi
  ver=$(cosign version 2>&1 | sed -n 's/^GitVersion:[[:space:]]*//p' | head -n 1)
  major=$(printf '%s\n' "$ver" | sed -n 's/^v\{0,1\}\([0-9][0-9]*\)\.[0-9][0-9]*.*/\1/p')
  if [ -z "$major" ]; then
    emit cosign FAIL "cannot read the version of the installed cosign (GitVersion: '${ver:-none}'); sign-off needs cosign >= $COSIGN_MIN_MAJOR. Install an official release and rerun"
  elif [ "$major" -lt "$COSIGN_MIN_MAJOR" ]; then
    emit cosign FAIL "cosign $ver is older than v$COSIGN_MIN_MAJOR: it cannot see the referrer signatures of the images and charts (verify-release.sh would only SKIP those checks). Install cosign $COSIGN_MIN_MAJOR or newer and rerun"
  else
    emit cosign PASS "cosign $ver"
  fi
}

# ----------------------------------------------------------------- binaries drilled
# record_binary ROLE NAME FILE: remember the SHA-256 of a binary the drills run and write it to the result
record_binary() {
  local sum
  sum=$(sha256_of "$3")
  BIN_LIST="$BIN_LIST$1	$2	$3	$sum
"
  printf '# binary\t%s\t%s\t%s\n' "$1" "$2" "$sum" >>"$TSV"
}

# verify_binaries: hash every recorded binary again, after the drills ran
verify_binaries() {
  local role name path sum now bad="" n=0
  while IFS='	' read -r role name path sum; do
    [ -n "$role" ] || continue
    n=$((n + 1))
    now=$(sha256_of "$path" 2>/dev/null || true)
    [ "$now" = "$sum" ] || bad="$bad $role($name)"
  done <<EOF
$BIN_LIST
EOF
  if [ -n "$bad" ]; then
    emit binaries FAIL "changed (or vanished) while the gate ran:$bad; the recorded hashes are not those of the binaries drilled"
  else
    emit binaries PASS "$n binaries hashed before the drills and again after, unchanged (# binary lines)"
  fi
}

# ------------------------------------------------------------- air-gapped server leg
# noroutes: Ip + Ip6 OutNoRoutes of the network namespace this process is in. A connect() or sendto() to
# an address with no route (everything but loopback, in a namespace that has only lo) adds one.
noroutes() {
  local a b
  [ -r /proc/net/snmp ] || return 1
  a=$(awk '$1 == "Ip:" { n++; if (n == 1) { for (i = 2; i <= NF; i++) if ($i == "OutNoRoutes") c = i } else if (c) print $c }' /proc/net/snmp)
  b=$(awk '$1 == "Ip6OutNoRoutes" { print $2 }' /proc/net/snmp6 2>/dev/null)
  [ -n "$a" ] || return 1
  printf '%s\n' $((a + ${b:-0}))
}

# run_bounded SECS OUTFILE CMD...: run CMD with output in OUTFILE; BRC = its exit status, 124 when it was
# stopped after SECS seconds (no GNU timeout needed)
run_bounded() {
  local secs=$1 of=$2 p i
  shift 2
  "$@" >"$of" 2>&1 &
  p=$!
  for ((i = 0; i < secs * 5; i++)); do
    kill -0 "$p" 2>/dev/null || break
    sleep 0.2
  done
  if kill -0 "$p" 2>/dev/null; then
    kill "$p" 2>/dev/null
    sleep 1
    kill -9 "$p" 2>/dev/null
    wait "$p" 2>/dev/null
    BRC=124
  else
    wait "$p"
    BRC=$?
  fi
}

# write_airgap_configs DIR PORT NAME ENC ENC_EXTRA HTTP_EXTRA: a minimal local-SQLite config on stdout
# (no secret in it). ENC is true|false for storage.encryption.enabled; ENC_EXTRA and HTTP_EXTRA are
# YAML lines (already indented, each ending in a newline) added under encryption: and http:
write_airgap_configs() {
  printf 'locale:\n  language: en\n  fallback_language: en\nstorage:\n  type: local\n  database:\n    path: "%s/%s.db"\n  encryption:\n    enabled: %s\n%ssecurity:\n  enable_file_permission_check: false\n  auto_fix_file_permissions: false\n  allow_unsafe_file_permissions: true\nserver:\n  http:\n    enabled: true\n    port: "%s"\n%ssoft_delete:\n  enabled: true\n  retention_days: 30\n' \
    "$1" "$3" "$4" "$5" "$2" "$6"
}

# airgap_probe BIN DIR: runs INSIDE the namespace (see airgap_leg). One line per step on stdout:
# "ok<TAB>step<TAB>detail" or "bad<TAB>step<TAB>detail"; stops at the first bad one.
airgap_probe() {
  local bin=$1 dir=$2 port=${RC_GATE_AIRGAP_PORT:-18090} netns=1 n0="" n1="" n2="" nn="" hostns="" i pid="" up=0 out
  local dwell=5 # seconds the booted server is watched; shortened only when no egress is measured anyway
  local refuse_secs=${RC_GATE_AIRGAP_REFUSE_SECS:-30} # how long a binary that should refuse to start is given to exit
  if [ "${RC_GATE_AIRGAP_NETNS:-}" = none ]; then netns=0; dwell=${RC_GATE_AIRGAP_DWELL:-5}; fi
  say() { printf '%s\t%s\t%s\n' "$1" "$2" "$3"; }
  # always run in the background: exec, so that kill reaches the server itself and not a wrapper subshell
  probe_env() { exec env -i PATH="$PATH" HOME="$dir" LC_ALL=C KEYORIX_MASTER_PASSWORD=rc-gate-airgap-probe-not-a-key "$@"; }
  mkdir -p "$dir/data"
  # encryption off needs the explicit opt-out, or the server refuses to start (exit 78)
  write_airgap_configs "$dir/data" "$port" boot false $'    insecure_disable_encryption_at_rest: true\n' "" >"$dir/boot.yaml"
  write_airgap_configs "$dir/data" "$port" autocert false $'    insecure_disable_encryption_at_rest: true\n' '    tls:
      enabled: true
      auto_cert: true
      domains: ["gate.invalid"]
' >"$dir/autocert.yaml"
  write_airgap_configs "$dir/data" "$port" kms true '    dek_path: "'"$dir"'/data/dek"
    salt_path: "'"$dir"'/data/salt"
    key_provider:
      type: aws-kms
' "" >"$dir/kms.yaml"

  if [ "$netns" = 1 ]; then
    ip link set lo up 2>"$dir/ip.err" || { say bad netns "cannot bring loopback up inside the namespace: $(head -n 1 "$dir/ip.err")"; return 1; }
    # A dial by hostname first asks the host's resolver. A loopback one (systemd-resolved 127.0.0.53, dnsmasq,
    # Go's 127.0.0.1:53 fallback) answers ECONNREFUSED on lo and the counter never moves, so a server that
    # phones home by name would pass. Point /etc/resolv.conf at addresses with no route (the namespace has a
    # private mount table) so that every lookup is a send the counter sees.
    hostns=$(awk '$1 == "nameserver" { printf "%s%s", (n++ ? "," : ""), $2 }' /etc/resolv.conf 2>/dev/null || true)
    printf 'nameserver 192.0.2.53\nnameserver 2001:db8::53\n' >"$dir/resolv.conf"
    mount --bind "$dir/resolv.conf" /etc/resolv.conf 2>"$dir/mount.err" || { say bad netns "cannot bind-mount a resolver with no route over /etc/resolv.conf inside the namespace ($(head -n 1 "$dir/mount.err" | cut -c1-120)): a lookup by hostname would be invisible"; return 1; }
    n0=$(noroutes) || { say bad netns "cannot read the no-route counters (/proc/net/snmp)"; return 1; }
    bash -c 'exec 3<>/dev/tcp/192.0.2.1/9' 2>/dev/null || true
    n1=$(noroutes) || { say bad netns "cannot read the no-route counters after the control dial"; return 1; }
    if ! [ "$n1" -gt "$n0" ]; then
      say bad netns "a deliberate dial-out to 192.0.2.1 did not move the no-route counter ($n0 -> $n1): this namespace cannot show egress, so a result from it would prove nothing"
      return 1
    fi
    bash -c 'exec 3<>/dev/tcp/rc-gate-witness.invalid/9' 2>/dev/null || true
    nn=$(noroutes) || { say bad netns "cannot read the no-route counters after the control dial by name"; return 1; }
    if ! [ "$nn" -gt "$n1" ]; then
      say bad netns "a dial by hostname did not move the no-route counter ($n1 -> $nn): DNS egress would be invisible, so a result from this namespace would prove nothing"
      return 1
    fi
    say ok netns "loopback only; a deliberate dial-out by address and by hostname moved the no-route counter $n0 -> $n1 -> $nn (the witness works; the host's resolver, ${hostns:-none}, is replaced inside the namespace)"
    n1=$nn
  else
    say ok netns "NOT ISOLATED (RC_GATE_AIRGAP_NETNS=none): egress is not measured; test hook only"
  fi

  run_bounded 30 "$dir/version.out" probe_env "$bin" --version
  if [ "$BRC" -ne 0 ] || ! [ -s "$dir/version.out" ]; then
    say bad starts "--version exited $BRC: $(head -n 1 "$dir/version.out" | cut -c1-120)"
    return 1
  fi

  run_bounded "$refuse_secs" "$dir/autocert.out" probe_env KEYORIX_CONFIG_PATH="$dir/autocert.yaml" "$bin"
  if [ "$BRC" -ne 78 ] || ! grep -q 'auto_cert' "$dir/autocert.out" || ! grep -q 'not available in this build' "$dir/autocert.out"; then
    say bad refuses.autocert "a config asking for ACME certificates must be refused with exit 78 and 'not available in this build'; got exit $BRC: $(tail -n 1 "$dir/autocert.out" | cut -c1-120)"
    return 1
  fi
  say ok refuses.autocert "ACME auto_cert refused, exit 78"

  run_bounded "$refuse_secs" "$dir/kms.out" probe_env KEYORIX_CONFIG_PATH="$dir/kms.yaml" "$bin"
  if [ "$BRC" -ne 78 ] || ! grep -q 'aws-kms' "$dir/kms.out" || ! grep -q 'excluded at compile time' "$dir/kms.out"; then
    say bad refuses.cloud-kms "a config asking for a cloud KMS must be refused with exit 78 and 'excluded at compile time'; got exit $BRC: $(tail -n 1 "$dir/kms.out" | cut -c1-120)"
    return 1
  fi
  say ok refuses.cloud-kms "aws-kms key provider refused, exit 78"

  if curl --noproxy '*' -sS -m 2 -o /dev/null "http://127.0.0.1:$port/health" 2>/dev/null; then
    say bad starts "127.0.0.1:$port already answers before the server was started, so /health would prove nothing; free the port or set RC_GATE_AIRGAP_PORT"
    return 1
  fi
  probe_env KEYORIX_CONFIG_PATH="$dir/boot.yaml" "$bin" >"$dir/boot.log" 2>&1 &
  pid=$!
  for ((i = 0; i < 150; i++)); do
    if curl --noproxy '*' -fsS -m 2 -o /dev/null "http://127.0.0.1:$port/health" 2>/dev/null; then up=1; break; fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.2
  done
  if [ "$up" != 1 ]; then
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    say bad starts "no 200 from http://127.0.0.1:$port/health within 30 s; server log tail: $(tail -n 2 "$dir/boot.log" | tr '\n\t' '  ' | cut -c1-200)"
    return 1
  fi
  sleep "$dwell" # let start-up work that is not on the request path (update checks, telemetry, ACME) run
  kill "$pid" 2>/dev/null
  for ((i = 0; i < 50; i++)); do kill -0 "$pid" 2>/dev/null || break; sleep 0.2; done
  kill -9 "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  say ok starts "--version answers and /health returned 200 on loopback"

  if [ "$netns" = 1 ]; then
    n2=$(noroutes) || { say bad egress "cannot read the no-route counters after the server ran"; return 1; }
    if [ "$n2" -ne "$n1" ]; then
      say bad egress "the server tried to reach a non-loopback address: no-route counter $n1 -> $n2 while it started and ran"
      return 1
    fi
    say ok egress "no outbound attempt (no-route counter unchanged at $n2 while it booted and ran)"
  fi
  return 0
}

# airgap_leg: the keyorix-server-airgap_<platform> binary of the candidate, run inside a loopback-only
# network namespace and a private mount table (root: unshare -nm; otherwise an unprivileged user namespace,
# unshare -Urnm); the probe replaces /etc/resolv.conf in it so that a lookup by hostname is visible too
airgap_leg() {
  local name=keyorix-server-airgap_$PLATFORM bin d logf rc=0 ok bad
  bin=$OUT/$CAND/$name
  d=$OUT/airgap
  logf=$OUT/legs/airgap.server.log
  mkdir -p "$OUT/legs" "$d"
  case $PLATFORM in
    linux_*) ;;
    *) emit airgap.server SKIP "not run: the air-gapped server is a Linux binary and this gate runs on platform $PLATFORM"; return ;;
  esac
  if ! awk -v n="$name" '$2 == n { f = 1 } END { exit !f }' "$OUT/$CAND/checksums.txt"; then
    emit airgap.server FAIL "checksums.txt of $CAND lists no $name: the candidate publishes no air-gapped server for $PLATFORM"
    return
  fi
  if ! check_sum "$OUT/$CAND" "$name"; then
    emit airgap.server FAIL "$name differs from the checksums.txt of $CAND (or is missing) - do NOT run it"
    return
  fi
  chmod +x "$bin"
  if [ "${RC_GATE_AIRGAP_NETNS:-}" != none ]; then
    if [ "$(uname -s)" != Linux ]; then
      emit airgap.server FAIL "this host is $(uname -s), not Linux: the air-gapped server cannot be run in a network namespace here; run the gate on Linux"
      return
    fi
    if ! have unshare || ! have ip || ! have mount; then
      emit airgap.server FAIL "needs unshare and mount (util-linux) and ip (iproute2) to give the server a network namespace with only loopback and a resolver with no route; install them and rerun"
      return
    fi
  fi
  have curl || { emit airgap.server FAIL "needs curl to ask /health"; return; }
  log "==> airgap.server ($name in a loopback-only network namespace); log: $logf"
  if [ "${RC_GATE_AIRGAP_NETNS:-}" = none ]; then
    bash "$SELF" --airgap-probe "$bin" "$d" >"$logf" 2>&1 || rc=$?
  elif [ "$(id -u)" = 0 ]; then
    unshare -nm bash "$SELF" --airgap-probe "$bin" "$d" >"$logf" 2>&1 || rc=$?
  else
    unshare -Urnm bash "$SELF" --airgap-probe "$bin" "$d" >"$logf" 2>&1 || rc=$?
  fi
  ok=$(awk -F'\t' '$1 == "ok" { printf "%s%s: %s", (n++ ? "; " : ""), $2, $3 }' "$logf")
  bad=$(awk -F'\t' '$1 == "bad" { print $2 ": " $3; exit }' "$logf")
  if [ "$rc" -eq 0 ] && [ -z "$bad" ] && [ -n "$ok" ]; then
    emit airgap.server PASS "$ok (log: $logf)"
  elif [ -n "$bad" ]; then
    emit airgap.server FAIL "$bad (log: $logf)"
  else
    emit airgap.server FAIL "could not run the probe in a network namespace (exit $rc: $(head -n 1 "$logf" | cut -c1-140)); run the gate as root, or allow unprivileged user namespaces (log: $logf)"
  fi
}

# ---------------------------------------------------------------------- drills
# candidate_needs_bundle TAG: true unless TAG is known to be v0.97.0 or lower (semver order, so
# v0.97.0-rc.1 is lower and v0.98.0-rc.1 is higher). Every release after v0.97.0 publishes
# checksums.txt.sigstore.json, so the gate demands it; a tag that cannot be parsed demands it too.
candidate_needs_bundle() {
  local core
  [[ $1 =~ ^v([0-9]+\.[0-9]+\.[0-9]+)([-.][0-9A-Za-z.-]+)?$ ]] || return 0
  core=${BASH_REMATCH[1]}
  [ "$core" = 0.97.0 ] && [ "${BASH_REMATCH[2]:0:1}" = . ] && return 0
  semver_lt 0.97.0 "$core"
}

run_verify() {
  local rc=0 out=$OUT/verify-release.txt ids n args=()
  # the bundle check is part of the gate: without it a candidate with no Sigstore bundle would pass.
  # RC_GATE_VERIFY_ARGS is added after it and is a test hook: a sign-off never uses it.
  if candidate_needs_bundle "$CAND"; then args=(--require-bundle); fi
  # shellcheck disable=SC2206 # deliberate word splitting of the operator's argument string
  [ -n "${RC_GATE_VERIFY_ARGS:-}" ] && args+=($RC_GATE_VERIFY_ARGS)
  log "==> verify-release.sh $CAND (assets: $OUT/$CAND)${args[*]:+ with ${args[*]}}"
  bash "$VERIFY" --repo "$REPO" --assets-dir "$OUT/$CAND" ${args[@]+"${args[@]}"} "$CAND" >"$out" 2>"$OUT/verify-release.err" || rc=$?
  # verify-release.sh checks its own private copy of checksums.txt; the digest recorded in the result is
  # of the file as downloaded. If the file changed while it ran, the result would name a manifest that
  # was not the one verified: fail instead of recording it.
  if [ -n "${CAND_SUM:-}" ] && [ "$(sha256_of "$OUT/$CAND/checksums.txt")" != "$CAND_SUM" ]; then
    emit verify-release FAIL "checksums.txt changed while verify-release.sh ran (recorded $CAND_SUM); the verified copy is not the recorded one (log: $out)"
    return 1
  fi
  case $rc in
    0)
      n=$(grep -c '^PASS' "$out" || true)
      emit verify-release PASS "all $n checks passed (log: $out)"
      ;;
    2)
      ids=$(awk '$1 == "SKIP" { printf "%s ", $2 }' "$out")
      emit verify-release SKIP "INCOMPLETE, not a pass: checks that could not run: ${ids:-unknown} (log: $out)"
      ;;
    1)
      ids=$(awk '$1 == "FAIL" { printf "%s ", $2 }' "$out")
      emit verify-release FAIL "failed checks: ${ids:-unknown} (log: $out)"
      ;;
    *)
      emit verify-release FAIL "verify-release.sh exited $rc: $(tail -1 "$OUT/verify-release.err" | cut -c1-160)"
      ;;
  esac
  return "$rc"
}

# run_drill LEG SCRIPT BACKEND [VAR=value ...]: one drill; the verdict comes from its exit status AND
# its last line, so a script that exits 0 without saying PASSED or SKIP is a FAIL (fail closed).
run_drill() {
  local leg=$1 script=$2 backend=$3 logf rc=0 last skips
  shift 3
  logf=$OUT/legs/$leg.log
  mkdir -p "$OUT/legs" "$OUT/drills"
  log "==> $leg ($script, $backend); log: $logf"
  (
    cd "$REPO_ROOT" || exit 3
    env -u DRILL_PG_DSN_FILE -u DRILL_PG_DSN_FILE2 -u DRILL_PG_DSN_FILE3 \
      DRILL_BACKEND="$backend" DRILL_ROOT="$OUT/drills" \
      DRILL_OLD_SERVER_BIN="$OUT/$PREV/keyorix-server_$PLATFORM" \
      DRILL_SERVER_BIN="$OUT/$CAND/keyorix-server_$PLATFORM" \
      DRILL_CLI_BIN="${CLI_OVERRIDE:-$OUT/$CAND/keyorix_$PLATFORM}" \
      "$@" bash "$DRILLS/$script"
  ) >"$logf" 2>&1 || rc=$?
  last=$(awk 'NF { l = $0 } END { print l }' "$logf")
  skips=$(grep '^SKIP ' "$logf" | cut -c1-110 | tr '\n' ';' || true)
  if [ "$rc" -ne 0 ]; then
    emit "$leg" FAIL "exit $rc: $(grep 'DRILL FAILED' "$logf" | tail -1 | cut -c1-200 || true) (log: $logf)"
  elif [[ $last == *" PASSED" ]]; then
    emit "$leg" PASS "$last${skips:+; partial SKIP: $skips}"
  elif [ -n "$skips" ]; then
    emit "$leg" SKIP "$skips"
  else
    emit "$leg" FAIL "exit 0 but the last line is neither '... PASSED' nor a SKIP line: '$(printf '%s' "$last" | cut -c1-120)' (log: $logf)"
  fi
}

pg_files_ok() { # N...: every dsnN.txt readable in RC_GATE_PG_DSN_DIR
  local n
  [ -n "${RC_GATE_PG_DSN_DIR:-}" ] || return 1
  for n in "$@"; do [ -r "$RC_GATE_PG_DSN_DIR/dsn$n.txt" ] || return 1; done
}

run_all_drills() {
  local d=${RC_GATE_PG_DSN_DIR:-}
  run_drill upgrade.sqlite upgrade.sh sqlite
  if pg_files_ok 1; then
    run_drill upgrade.postgres upgrade.sh postgres "DRILL_PG_DSN_FILE=$d/dsn1.txt"
  else
    emit upgrade.postgres SKIP "postgres SKIP: RC_GATE_PG_DSN_DIR unset, or dsn1.txt in it not readable (needs an EMPTY database)"
  fi
  run_drill backup-restore.sqlite backup-restore.sh sqlite
  if pg_files_ok 2 3; then
    if pg_files_ok 4; then
      run_drill backup-restore.postgres backup-restore.sh postgres "DRILL_PG_DSN_FILE=$d/dsn2.txt" "DRILL_PG_DSN_FILE2=$d/dsn3.txt" "DRILL_PG_DSN_FILE3=$d/dsn4.txt"
    else
      run_drill backup-restore.postgres backup-restore.sh postgres "DRILL_PG_DSN_FILE=$d/dsn2.txt" "DRILL_PG_DSN_FILE2=$d/dsn3.txt"
    fi
  else
    emit backup-restore.postgres SKIP "postgres SKIP: RC_GATE_PG_DSN_DIR unset or dsn2.txt/dsn3.txt not readable (needs two EMPTY databases)"
  fi
}

# ----------------------------------------------------------------- trust legs
# The trust legs are never SKIP: a key the release cannot prove is a release that must not ship.
fail_trust() { # REASON
  emit trust.readback FAIL "not run: $1"
  emit trust.probe FAIL "not run: $1"
}

trust_key_sums() { # -> "update.pub=<sha|missing><TAB>license.pub=<sha|missing>"
  local p out=""
  for p in update license; do
    if [ -f "$TRUST_DIR/$p.pub" ]; then out="$out${out:+$'\t'}$p.pub=$(sha256_of "$TRUST_DIR/$p.pub")"
    else out="$out${out:+$'\t'}$p.pub=missing"; fi
  done
  printf '%s\n' "$out"
}

run_trust() {
  local cli=$OUT/$CAND/keyorix_$PLATFORM srv=$OUT/$CAND/keyorix-server_$PLATFORM logf=$OUT/legs/trust.readback.log b bad="" n
  mkdir -p "$OUT/legs"
  printf '# trust-keys\t%s\n' "$(trust_key_sums)" >>"$TSV"
  log "==> trust.readback (binary-readback.sh keys, against $TRUST_DIR); log: $logf"
  : >"$logf"
  for b in "$cli" "$srv"; do
    bash "$READBACK" keys "$b" "$TRUST_DIR" >>"$logf" 2>&1 || bad="$bad $(basename "$b")"
  done
  # keys passes a CLI whose purpose it could not read (another platform, no key); the gate does not
  if [ -z "$bad" ] && ! grep -q "^binary-readback: keys purpose OK: $(basename "$cli") " "$logf"; then
    bad=" $(basename "$cli") (purpose not read: $(grep -E 'purpose not read|no purpose' "$logf" | head -n 1 | cut -c1-160))"
  fi
  if [ -z "$bad" ]; then
    emit trust.readback PASS "CLI and server embed exactly the update and license lists of deploy/trust; the CLI trusts each key for its own purpose only (server: lists compared, purpose not readable offline) (log: $logf)"
  else
    emit trust.readback FAIL "embedded keys differ from deploy/trust or a key is trusted for the wrong purpose in:$bad: $(grep -E 'DIFFER|^FAIL|cannot' "$logf" | head -n 2 | tr '\n' ' ' | cut -c1-240) (log: $logf)"
  fi

  logf=$OUT/legs/trust.probe.log
  if [ -z "$PROBES_DIR" ]; then
    emit trust.probe FAIL "no --probes DIR: the probes signed at the key ceremony (one per committed key, active and standby) are required; without them nothing proves the committed public keys match the private keys"
    return
  fi
  log "==> trust.probe (binary-readback.sh probes $PROBES_DIR); log: $logf"
  if bash "$READBACK" probes "$cli" "$PROBES_DIR" "$TRUST_DIR" >"$OUT/legs/trust.probe.out" 2>"$logf"; then
    n=0
    while IFS=$'\t' read -r kind purpose id sum file; do
      [ "$kind" = probe ] || continue
      printf '# probe\t%s\t%s\t%s\t%s\n' "$purpose" "$id" "$sum" "$file" >>"$TSV"
      n=$((n + 1))
    done <"$OUT/legs/trust.probe.out"
    if [ "$n" -gt 0 ]; then
      emit trust.probe PASS "$n probe(s) in $PROBES_DIR verified by the candidate CLI, each by its own key and purpose: $(awk -F'\t' '$1 == "probe" { printf "%s/%s ", $2, $3 }' "$OUT/legs/trust.probe.out")"
    else
      emit trust.probe FAIL "binary-readback.sh probes exited 0 but reported no probe (log: $logf)"
    fi
  else
    emit trust.probe FAIL "$(grep -E '^FAIL|binary-readback:' "$logf" | head -n 3 | tr '\n' ' ' | cut -c1-300) (log: $logf)"
  fi
}

# probe_rows FILE: the "purpose<TAB>id<TAB>sha256<TAB>file" rows a result records, sorted
probe_rows() { awk -F'\t' 'BEGIN { OFS = "\t" } $1 == "# probe" { print $2, $3, $4, $5 }' "$1" | sort; }

# probes_dir_rows DIR: "sha256<TAB>file" of every regular file in DIR, sorted
probes_dir_rows() {
  local f
  for f in "$1"/* "$1"/.[!.]*; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    printf '%s\t%s\n' "$(sha256_of "$f" 2>/dev/null || echo unreadable)" "$(basename "$f")"
  done | sort
}

skip_drills() { # REASON
  emit upgrade.sqlite SKIP "not run: $1"
  emit upgrade.postgres SKIP "not run: $1"
  emit backup-restore.sqlite SKIP "not run: $1"
  emit backup-restore.postgres SKIP "not run: $1"
  emit airgap.server SKIP "not run: $1"
  emit binaries SKIP "not run: $1"
}

# ------------------------------------------------------------- result checking
REQUIRED_LEGS="cosign download verify-release previous.checksum trust.readback trust.probe upgrade.sqlite upgrade.postgres backup-restore.sqlite backup-restore.postgres airgap.server binaries"
SIGNOFF_PLATFORM=linux_amd64

# check_result FILE [CANDIDATE]: 0 only for a complete TSV with no FAIL (and no SKIP unless allowed)
check_result() {
  local f=$1 want=${2:-} leg st bad=0 head hooks sum plat commit wt role name wname rsum pub
  [ -r "$f" ] || { log "rc-gate: cannot read $f"; return 1; }
  head=$(head -n 1 "$f")
  case $head in "# rc-gate"*) ;; *) log "rc-gate: $f is not an rc-gate result (first line: ${head:-empty})"; return 1 ;; esac
  plat=$(printf '%s\n' "$head" | tr '\t' '\n' | sed -n 's/^platform=//p' | head -n 1)
  if [ "$plat" != "$SIGNOFF_PLATFORM" ]; then
    case $plat in
      darwin_*) log "rc-gate: $f was made on platform $plat (macOS): that run drilled binaries no air-gapped customer installs, not the Linux server, CLI and air-gapped server; sign-off needs platform=$SIGNOFF_PLATFORM. Rerun the gate on Linux amd64 (the e2e VM)" ;;
      *) log "rc-gate: $f was made on platform '${plat:-none}'; sign-off needs platform=$SIGNOFF_PLATFORM, the platform of the binaries an air-gapped customer installs. Rerun the gate on Linux amd64 (the e2e VM)" ;;
    esac
    return 1
  fi
  if grep -q '^# cli-override' "$f"; then
    log "rc-gate: $f was made with --cli-bin (not the candidate's release CLI); rerun without it"
    return 1
  fi
  hooks=$(awk -F'\t' '$1 == "# hooks" { h = $2 } END { print h }' "$f")
  if [ -z "$hooks" ]; then
    log "rc-gate: $f has no '# hooks' line (made by an older gate, or edited); rerun the gate"
    return 1
  fi
  if [ "$hooks" != none ]; then
    log "rc-gate: $f was made through test hooks ($hooks), not against the published assets; rerun without them"
    return 1
  fi
  sum=$(awk -F'\t' '$1 == "# checksums-sha256" { s = $2 } END { print s }' "$f")
  if ! [[ $sum =~ ^[0-9a-f]{64}$ ]]; then
    log "rc-gate: $f records no candidate checksums.txt SHA-256 ('# checksums-sha256' line missing or malformed); rerun the gate"
    return 1
  fi
  if [ -n "$CHECKSUMS_FILE" ]; then
    [ -r "$CHECKSUMS_FILE" ] || { log "rc-gate: cannot read $CHECKSUMS_FILE"; return 1; }
    if [ "$(sha256_of "$CHECKSUMS_FILE")" != "$sum" ]; then
      log "rc-gate: $f was made for a different checksums.txt than $CHECKSUMS_FILE (recorded $sum)"
      return 1
    fi
  fi
  commit=$(awk -F'\t' '$1 == "# commit" { c = $2 } END { print c }' "$f")
  if ! [[ $commit =~ ^[0-9a-f]{40}$ ]]; then
    log "rc-gate: $f records no checkout commit ('# commit' line missing, malformed or 'unknown'): the drills and verify-release.sh come from the checkout, so the result must say which one; rerun the gate in a git checkout"
    return 1
  fi
  wt=$(awk -F'\t' '$1 == "# worktree" { w = $2 } END { print w }' "$f")
  if [ "$wt" != clean ]; then
    log "rc-gate: $f was made from a checkout whose tracked files were modified (or whose state is not recorded: '${wt:-none}'); the drills and verify-release.sh are not those of commit $commit. Rerun from a clean checkout"
    return 1
  fi
  if [ -n "$COMMIT_WANT" ] && [ "$commit" != "$COMMIT_WANT" ]; then
    log "rc-gate: $f was made from commit $commit, not the expected $COMMIT_WANT"
    return 1
  fi
  for role in candidate-server candidate-cli candidate-airgap-server previous-server; do
    rsum=$(awk -F'\t' -v r="$role" '$1 == "# binary" && $2 == r { s = $4 } END { print s }' "$f")
    if ! [[ $rsum =~ ^[0-9a-f]{64}$ ]]; then
      log "rc-gate: $f records no SHA-256 for the drilled binary '$role' ('# binary' line missing or malformed); rerun the gate"
      return 1
    fi
    if [ -n "$CHECKSUMS_FILE" ] && [ "${role#candidate-}" != "$role" ]; then
      name=$(awk -F'\t' -v r="$role" '$1 == "# binary" && $2 == r { n = $3 } END { print n }' "$f")
      case $role in
        candidate-server) wname=keyorix-server_$SIGNOFF_PLATFORM ;;
        candidate-cli) wname=keyorix_$SIGNOFF_PLATFORM ;;
        *) wname=keyorix-server-airgap_$SIGNOFF_PLATFORM ;;
      esac
      if [ "$name" != "$wname" ]; then
        log "rc-gate: $f records '$name' for the drilled binary '$role', not $wname: the binary name is not bound to the sign-off platform"
        return 1
      fi
      pub=$(awk -v n="$name" '$2 == n { print $1 }' "$CHECKSUMS_FILE")
      if [ "$pub" != "$rsum" ]; then
        log "rc-gate: $f drilled $role ($name) with SHA-256 $rsum, but $CHECKSUMS_FILE publishes '${pub:-no such file}' for it"
        return 1
      fi
    fi
  done
  if ! awk -F'\t' '$1 == "# trust-keys" && $2 ~ /^update\.pub=[0-9a-f]{64}$/ && $3 ~ /^license\.pub=[0-9a-f]{64}$/ { ok = 1 } END { exit !ok }' "$f"; then
    log "rc-gate: $f records no SHA-256 of deploy/trust/update.pub and license.pub ('# trust-keys' line missing or malformed); rerun the gate"
    return 1
  fi
  local p rows
  rows=$(probe_rows "$f")
  if printf '%s\n' "$rows" | awk -F'\t' 'NF && !($1 ~ /^(update|license)$/ && $2 ~ /^[A-Za-z0-9._-]+$/ && $3 ~ /^[0-9a-f]{64}$/ && $4 ~ /^[A-Za-z0-9._-]+\.(bundle|token)$/) { bad = 1 } END { exit !bad }'; then
    log "rc-gate: $f holds a malformed '# probe' row; rerun the gate"
    return 1
  fi
  for p in update license; do
    if ! printf '%s\n' "$rows" | awk -F'\t' -v p="$p" '$1 == p { ok = 1 } END { exit !ok }'; then
      log "rc-gate: $f records no verified $p probe ('# probe' rows from the trust.probe leg); rerun the gate with --probes DIR"
      return 1
    fi
  done
  if [ -n "$PROBES_DIR" ]; then
    [ -d "$PROBES_DIR" ] || { log "rc-gate: no such probe directory: $PROBES_DIR"; return 1; }
    if [ "$(printf '%s\n' "$rows" | awk -F'\t' 'NF { print $3 "\t" $4 }' | sort)" != "$(probes_dir_rows "$PROBES_DIR")" ]; then
      log "rc-gate: the probes recorded in $f are not the files in $PROBES_DIR (recorded: $(printf '%s\n' "$rows" | awk -F'\t' 'NF { printf "%s ", $4 }'))"
      return 1
    fi
  fi
  if [ -n "$want" ]; then
    case $head in *"candidate=$want"$'\t'*) ;; *) log "rc-gate: $f is for another candidate (header: $head)"; return 1 ;; esac
  fi
  for leg in $REQUIRED_LEGS; do
    st=$(awk -F'\t' -v l="$leg" '$1 == l { s = $2 } END { print s }' "$f")
    case $st in
      PASS) ;;
      SKIP) if [ "$ALLOW_SKIP" = 1 ]; then log "  $leg: SKIP (allowed)"; else log "  $leg: SKIP"; bad=1; fi ;;
      FAIL) log "  $leg: FAIL"; bad=1 ;;
      *) log "  $leg: missing from the result"; bad=1 ;;
    esac
  done
  if awk -F'\t' '$1 !~ /^#/ && $2 == "FAIL" { f = 1 } END { exit !f }' "$f"; then log "  the result holds a FAIL row"; bad=1; fi
  [ "$bad" = 0 ]
}

# ------------------------------------------------------------------------ main
main() {
  while [ $# -gt 0 ]; do
    case $1 in
      --dir) OUT=${2:?--dir needs DIR}; shift 2 ;;
      --refresh) REFRESH=1; shift ;;
      --cli-bin) CLI_OVERRIDE=${2:?--cli-bin needs FILE}; shift 2 ;;
      --strict) STRICT=1; shift ;;
      --allow-skip) ALLOW_SKIP=1; shift ;;
      --check-result) CHECK_FILE=${2:?--check-result needs FILE}; shift 2 ;;
      --checksums) CHECKSUMS_FILE=${2:?--checksums needs FILE}; shift 2 ;;
      --commit) COMMIT_WANT=${2:?--commit needs a 40-character commit SHA}; shift 2 ;;
      --probes) PROBES_DIR=${2:?--probes needs DIR}; shift 2 ;;
      --airgap-probe) airgap_probe "${2:?BIN}" "${3:?DIR}"; exit $? ;; # internal: runs inside the namespace
      -h | --help) usage; exit 0 ;;
      -*) usage >&2; die "unknown option: $1" ;;
      *)
        if [ -z "$CAND" ]; then CAND=$1
        elif [ -z "$PREV" ]; then PREV=$1
        else die "at most two tags: CANDIDATE [PREVIOUS]"; fi
        shift
        ;;
    esac
  done

  [ -z "$COMMIT_WANT" ] || [[ $COMMIT_WANT =~ ^[0-9a-f]{40}$ ]] || die "--commit needs the full 40-character lower-case commit SHA, got '$COMMIT_WANT'"
  if [ -n "$CHECK_FILE" ]; then
    if check_result "$CHECK_FILE" "$CAND"; then log "rc-gate: $CHECK_FILE is green"; exit 0; fi
    log "rc-gate: $CHECK_FILE is NOT green"
    exit 1
  fi

  [ -n "$CAND" ] || { usage >&2; die "CANDIDATE-TAG is required (for example v0.97.0-rc.1)"; }
  local tagre='^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.-]+)?$'
  [[ $CAND =~ $tagre ]] || die "tag must look like v1.2.3 or v1.2.3-rc.1, got '$CAND'"
  [ -z "$PREV" ] || [[ $PREV =~ $tagre ]] || die "previous tag must look like v1.2.3, got '$PREV'"
  [ "$CAND" != "$PREV" ] || die "candidate and previous are the same tag"
  [[ $REPO =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "RC_GATE_REPO must be OWNER/NAME"
  local t
  for t in curl jq awk bash go; do have "$t" || die "required tool missing: $t"; done
  have sha256sum || have shasum || die "required tool missing: sha256sum (or shasum)"
  [ -f "$VERIFY" ] || die "verify-release script not found: $VERIFY"
  [ -d "$DRILLS" ] || die "drills directory not found: $DRILLS"
  [ -f "$READBACK" ] || die "binary-readback script not found: $READBACK"
  if [ -n "$PROBES_DIR" ]; then
    [ -d "$PROBES_DIR" ] || die "no such probe directory: $PROBES_DIR"
    PROBES_DIR=$(cd "$PROBES_DIR" && pwd)
  fi
  PLATFORM=$(host_platform) || die "unsupported host $(uname -sm); set RC_GATE_PLATFORM (linux_amd64, linux_arm64, darwin_amd64, darwin_arm64)"

  [ -n "$OUT" ] || OUT=$REPO_ROOT/tmp/rc-gate-$CAND
  mkdir -p "$OUT" || die "cannot create $OUT"
  OUT=$(cd "$OUT" && pwd)
  TSV=$OUT/rc-gate-result.tsv

  if [ -z "$PREV" ]; then
    log "==> finding the previous release below $CAND in $REPO"
    releases_json "$OUT/releases.json" || die "cannot list the releases of $REPO (GitHub API); name the previous tag as the second argument"
    PREV=$(pick_previous "$CAND" "$OUT/releases.json") || die "no published final release below $CAND in $REPO; name the previous tag as the second argument"
    log "    previous release: $PREV"
  fi

  printf '# rc-gate\tcandidate=%s\tprevious=%s\tplatform=%s\tutc=%s\n' "$CAND" "$PREV" "$PLATFORM" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$TSV"
  HOOKS=$(hooks_in_use)
  printf '# hooks\t%s\n' "$HOOKS" >>"$TSV"
  # the checkout the drills and verify-release.sh were taken from
  local commit wt=clean
  commit=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null) || commit=unknown
  if [ "$commit" = unknown ]; then wt=unknown
  elif [ -n "$(git -C "$REPO_ROOT" status --porcelain --untracked-files=no 2>/dev/null || echo unreadable)" ]; then wt=modified; fi
  printf '# commit\t%s\n# worktree\t%s\n' "$commit" "$wt" >>"$TSV"
  [ "$wt" = clean ] || log "NOTE: the checkout is $wt (commit $commit); this result is not eligible for the final-tag check"
  printf 'leg\tstatus\tdetail\n' >>"$TSV"
  [ "$HOOKS" = none ] || log "NOTE: test hooks set ($HOOKS); this result is not eligible for the final-tag check"
  printf 'rc-gate: candidate %s, previous %s, platform %s, results in %s\n' "$CAND" "$PREV" "$PLATFORM" "$OUT" >&2

  cosign_leg
  DL_ERR=""
  DL_N=0
  if download_candidate && download_previous; then
    emit download PASS "$DL_N assets of $CAND and the $PLATFORM server/CLI of $PREV in $OUT"
    CAND_SUM=$(sha256_of "$OUT/$CAND/checksums.txt")
    printf '# checksums-sha256\t%s\n' "$CAND_SUM" >>"$TSV"
  else
    emit download FAIL "${DL_ERR:-download failed}"
    fail_trust "download FAILED"
    skip_drills "download FAILED"
    summary # exits
  fi

  local vrc=0
  run_verify || vrc=$?
  if [ "$vrc" = 1 ] || [ "$vrc" -gt 2 ]; then GATE_BLOCK="verify-release FAILED"; fi

  local bad=""
  for t in "keyorix-server_$PLATFORM" "keyorix_$PLATFORM"; do
    check_sum "$OUT/$PREV" "$t" || bad="$bad $t"
  done
  if [ -z "$bad" ]; then
    emit previous.checksum PASS "$PLATFORM server and CLI of $PREV match its checksums.txt (its signature is not checked here)"
  else
    emit previous.checksum FAIL "sha256 differs from $PREV checksums.txt:$bad - do NOT run them"
    GATE_BLOCK="${GATE_BLOCK:+$GATE_BLOCK, }previous.checksum FAILED"
  fi

  if [ -n "$GATE_BLOCK" ]; then
    fail_trust "$GATE_BLOCK, the downloaded binaries were not executed"
    skip_drills "$GATE_BLOCK, no drill started"
    summary # exits
  fi

  chmod +x "$OUT/$PREV/keyorix-server_$PLATFORM" "$OUT/$CAND/keyorix-server_$PLATFORM" "$OUT/$CAND/keyorix_$PLATFORM"
  printf '# old-server\t%s\n# new-server\t%s\n' \
    "$("$OUT/$PREV/keyorix-server_$PLATFORM" --version 2>&1 | head -n 1)" \
    "$("$OUT/$CAND/keyorix-server_$PLATFORM" --version 2>&1 | head -n 1)" >>"$TSV"
  if [ -n "$CLI_OVERRIDE" ]; then
    printf '# cli-override\t%s\n' "$CLI_OVERRIDE" >>"$TSV"
    log "NOTE: the drills drive the servers with $CLI_OVERRIDE, not the candidate's release CLI; this result is not eligible for the final-tag check"
  fi
  record_binary candidate-server "keyorix-server_$PLATFORM" "$OUT/$CAND/keyorix-server_$PLATFORM"
  record_binary candidate-cli "keyorix_$PLATFORM" "$OUT/$CAND/keyorix_$PLATFORM"
  record_binary previous-server "keyorix-server_$PLATFORM" "$OUT/$PREV/keyorix-server_$PLATFORM"
  [ ! -f "$OUT/$CAND/keyorix-server-airgap_$PLATFORM" ] || record_binary candidate-airgap-server "keyorix-server-airgap_$PLATFORM" "$OUT/$CAND/keyorix-server-airgap_$PLATFORM"
  run_trust # always the candidate's own release CLI, never --cli-bin
  run_all_drills
  airgap_leg
  verify_binaries
  summary
}

summary() {
  local verdict code
  if [ "$N_FAIL" -gt 0 ]; then verdict=FAILED; code=1
  elif [ "$N_SKIP" -gt 0 ] && [ "$STRICT" = 1 ]; then verdict="INCOMPLETE (--strict: a SKIP is not a pass)"; code=2
  elif [ "$N_SKIP" -gt 0 ]; then verdict="PASSED with $N_SKIP SKIP (each names its reason; NOT a full pass)"; code=0
  else verdict=PASSED; code=0; fi
  printf '\nRC GATE %s: %s pass, %s fail, %s skip; candidate %s, previous %s; result %s\n' "$verdict" "$N_PASS" "$N_FAIL" "$N_SKIP" "$CAND" "$PREV" "$TSV"
  exit "$code"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
