#!/usr/bin/env bash
# scripts/release/rc-gate-selftest.sh -- self-test of rc-gate.sh (RC-GATE-DRILLS-NOV-1).
#
# No network, no real release, no server: rc-gate.sh runs against a fixture release tree
# (RC_GATE_ASSET_BASE), a stub verify-release.sh and stub drills that record what the gate handed
# them. What it calibrates, red AND green, is the exit status and the result lines:
#   1. green: every leg PASS, exit 0; the previous release is picked from a releases listing (newest
#      FINAL below the candidate, numeric order, no draft, no pre-release); the drills get the
#      previous server as DRILL_OLD_SERVER_BIN, the candidate's server and CLI, the right PostgreSQL
#      files, and a PostgreSQL file in the caller's environment never reaches a SQLite leg;
#   2. red: a failing drill leg, a failing verify-release (no drill may start), a previous binary
#      that does not match its checksums.txt (no drill may start), a candidate with a missing asset,
#      a drill that exits 0 without saying PASSED or SKIP (fail closed);
#   3. SKIP: no PostgreSQL directory gives named SKIP legs and exit 0, --strict exit 2; a drill that
#      skips a sub-leg is PASS with the SKIP in the detail;
#   4. the REAL verify-release.sh on a fixture directory missing assets fails the gate;
#   5. fetch_asset and pick_previous on their own (reuse, --refresh, partial file, bad name);
#   6. --check-result accepts the green TSV (with its hooks line rewritten to "none": this selftest
#      can only run through hooks, a real run has none) and refuses a FAIL, a SKIP, a missing leg,
#      another candidate and a file that is not a gate result;
#   8. the Linux leg (RC-GATE-LINUX-1): --check-result requires platform=linux_amd64 and says why on a
#      darwin result; the result records the checked-out commit and the SHA-256 of every binary
#      drilled, and --check-result refuses without them (and, with --commit / --checksums, a
#      different commit or a hash the release does not publish); cosign missing, older than 3 or
#      unreadable is a FAIL leg; the air-gapped server leg fails for a server that does not start,
#      accepts ACME certificates or a cloud KMS, differs from checksums.txt, is not published, and (in
#      a real network namespace, Linux only) one that dials out; a binary changed during the run is a FAIL.
#   9. the trust legs (TRUST-PROBE-1, through a stub binary-readback.sh): both are REQUIRED and never
#      SKIP; no --probes DIR, a failing probe or a failing readback is a FAIL; a blocked gate makes them
#      FAIL "not run"; the result records the key-file hashes and one "# probe" row per probe, and
#      --check-result refuses a result without them, without a probe for each purpose, or (--probes
#      DIR) whose probes are not the files in DIR. binary-readback.sh itself is calibrated with real
#      CLI builds and in-memory keys by TestTrustProbeKeysAndProbes (trust_probe_test.go);
#   7. a result that cannot lie (F-09/F-10): every hook that was set is recorded with its value, the
#      candidate's checksums.txt SHA-256 is recorded, --check-result refuses a result made through
#      any hook, one with no hooks line or no well-formed checksum line, and (--checksums FILE) one
#      whose recorded checksum differs from the published checksums.txt.
#
# Usage: scripts/release/rc-gate-selftest.sh   (exit 0 = all cases green)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GATE="$HERE/rc-gate.sh"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILS=0
check() { # <name> <exit-status-of-the-case> (0 = pass)
    if [ "$2" -eq 0 ]; then echo "PASS: $1"; else echo "FAIL: $1"; FAILS=$((FAILS + 1)); fi
}
sha256_of() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

PLAT=linux_amd64
CAND=v1.0.0-rc.1
PREV=v0.9.10

# --- fixture release tree --------------------------------------------------------------------------
AIRGAP_MODE_FILE="$WORK/airgap-mode" # read by the air-gapped server stub (the probe starts it with an empty environment)
airgap_mode() { printf '%s\n' "$1" >"$AIRGAP_MODE_FILE"; }
airgap_mode good
mk_airgap_stub() { # FILE: a stand-in for keyorix-server-airgap_*; behaviour from $AIRGAP_MODE_FILE
    cat >"$1" <<EOF
#!/bin/sh
mode=\$(cat "$AIRGAP_MODE_FILE")
if [ "\$1" = --version ]; then [ "\$mode" = no-version ] && exit 3; echo "keyorix-server vX (air-gapped selftest fixture)"; exit 0; fi
cfg=\${KEYORIX_CONFIG_PATH:-}
serve() {
    [ "\$mode" = dial-out ] && { sh -c 'exec 3<>/dev/tcp/192.0.2.1/9' 2>/dev/null || bash -c 'exec 3<>/dev/tcp/192.0.2.1/9' 2>/dev/null || true; }
    [ "\$mode" = dial-name ] && { bash -c 'exec 3<>/dev/tcp/updates.example.com/443' 2>/dev/null || true; } # a phone-home by hostname
    port=\$(sed -n 's/.*port: "\([0-9]*\)".*/\1/p' "\$cfg")
    exec python3 -c 'import http.server,sys; http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), type("H", (http.server.BaseHTTPRequestHandler,), {"do_GET": lambda s: (s.send_response(200), s.end_headers()), "log_message": lambda *a: None})).serve_forever()' "\$port"
}
if grep -q '^    enabled: false' "\$cfg"; then # storage.encryption.enabled: false needs the opt-out, as in the real server
    if ! grep -q insecure_disable_encryption_at_rest "\$cfg"; then
        echo 'storage.encryption.enabled is false or not set: set storage.encryption.insecure_disable_encryption_at_rest: true to run without encryption' >&2; exit 78
    fi
    echo seen >"$AIRGAP_MODE_FILE.enc-optout" # the probe config carried the opt-out
fi
if grep -q auto_cert "\$cfg"; then
    [ "\$mode" = accept-autocert ] && serve
    echo "Configuration is invalid: server.http.tls.auto_cert: true is not available in this build" >&2; exit 78
fi
if grep -q aws-kms "\$cfg"; then
    [ "\$mode" = accept-kms ] && serve
    echo 'encryption key_provider type "aws-kms" is not available in this build (its cloud SDK was excluded at compile time)' >&2; exit 78
fi
[ "\$mode" = no-boot ] && { echo "boom" >&2; exit 1; }
serve
EOF
    chmod +x "$1"
}
mk_world() { # TAG [PLATFORM [noairgap]]: the files a tag publishes, as far as the gate reads them
    local d="$WORK/assets/$1" f pl=${2:-$PLAT} files
    mkdir -p "$d"
    for f in keyorix-server keyorix; do
        printf '#!/bin/sh\necho "%s %s (selftest fixture)"\n' "$f" "$1" >"$d/${f}_$pl"
        chmod +x "$d/${f}_$pl"
    done
    files="keyorix-server_$pl keyorix_$pl keyorix_${pl}_sbom.cdx.json"
    if [ "${3:-}" != noairgap ] && [ "$pl" = "$PLAT" ]; then
        mk_airgap_stub "$d/keyorix-server-airgap_$pl"
        files="$files keyorix-server-airgap_$pl"
    fi
    printf '{"bomFormat":"CycloneDX"}\n' >"$d/keyorix_${pl}_sbom.cdx.json"
    for f in $files; do
        printf '%s  %s\n' "$(sha256_of "$d/$f")" "$f"
    done >"$d/checksums.txt"
    printf 'sig\n' >"$d/checksums.txt.sig"
    printf 'pem\n' >"$d/checksums.txt.pem"
    printf '{}\n' >"$d/checksums.txt.sigstore.json" # published after v0.97.0; the gate asks verify-release.sh to require it
}
mk_world "$CAND"
mk_world "$PREV"
CAND2=v1.0.0-rc.2 # publishes no air-gapped server
mk_world "$CAND2" "$PLAT" noairgap
CAND3=v1.0.0-rc.3 # a macOS candidate: the platform the old gate would happily run on a Mac
PREV3=v0.9.9
mk_world "$CAND3" darwin_arm64
mk_world "$PREV3" darwin_arm64
# a cosign for the PATH of every gate run: its version comes from STUB_COSIGN_VERSION
mkdir -p "$WORK/bin"
cat >"$WORK/bin/cosign" <<'EOF'
#!/bin/sh
[ "$1" = version ] || exit 2
case ${STUB_COSIGN_VERSION:-v3.0.2} in none) exit 0 ;; esac
printf 'GitVersion:    %s\n' "${STUB_COSIGN_VERSION:-v3.0.2}"
EOF
chmod +x "$WORK/bin/cosign"
cat >"$WORK/releases.json" <<'EOF'
[
 {"tag_name": "v1.0.0",       "draft": false, "prerelease": false},
 {"tag_name": "v1.0.0-rc.1",  "draft": false, "prerelease": true},
 {"tag_name": "v0.9.11",      "draft": true,  "prerelease": false},
 {"tag_name": "v0.9.10",      "draft": false, "prerelease": false},
 {"tag_name": "v0.9.9",       "draft": false, "prerelease": false}
]
EOF
mkdir -p "$WORK/pg"
for n in 1 2 3 4; do printf 'postgres://u:p@127.0.0.1:5432/db%s\n' "$n" >"$WORK/pg/dsn$n.txt"; done

# --- stubs: verify-release.sh and the two drills --------------------------------------------------------
mkdir -p "$WORK/stub/drills"
cat >"$WORK/stub/verify.sh" <<'EOF'
#!/usr/bin/env bash
echo "$*" >"$STUB_RECORD_DIR/verify.args"
if [ -n "${STUB_SWAP_CHECKSUMS:-}" ]; then # the A-B-A window: the file the gate recorded changes while verify-release runs
    while [ $# -gt 0 ]; do [ "$1" = --assets-dir ] && echo "# swapped" >>"$2/checksums.txt"; shift; done
fi
case ${STUB_VERIFY_RC:-0} in
    0) echo "PASS  release.assets  stub" ;;
    1) echo "FAIL  release.checksums.binaries  stub" ;;
    2) echo "SKIP  release.signature.cosign  stub" ;;
esac
exit "${STUB_VERIFY_RC:-0}"
EOF
for s in upgrade backup-restore; do
    cat >"$WORK/stub/drills/$s.sh" <<'EOF'
#!/usr/bin/env bash
name="$(basename "$0" .sh)"
var="STUB_MODE_$(printf '%s_%s' "$name" "$DRILL_BACKEND" | tr '-' '_')"
mode="${!var:-pass}"
{
    echo "OLD=$DRILL_OLD_SERVER_BIN"
    echo "NEW=$DRILL_SERVER_BIN"
    echo "CLI=$DRILL_CLI_BIN"
    echo "PG=${DRILL_PG_DSN_FILE:-}|${DRILL_PG_DSN_FILE2:-}|${DRILL_PG_DSN_FILE3:-}"
} >"$STUB_RECORD_DIR/$name.$DRILL_BACKEND"
[ -z "${STUB_SWAP_BIN:-}" ] || echo "# changed by the drill" >>"$DRILL_SERVER_BIN"
label="$(printf '%s' "$name" | tr 'a-z-' 'A-Z ') DRILL"
case "$mode" in
    pass) echo "    elapsed: 1s (backend: $DRILL_BACKEND)"; echo "$label PASSED" ;;
    fail) echo "DRILL FAILED: stub boom" >&2; exit 1 ;;
    skip) echo "SKIP $DRILL_BACKEND: stub has no database" ;;
    silent) exit 0 ;;
    partial) echo "SKIP $DRILL_BACKEND: stub tamper leg"; echo "$label PASSED" ;;
esac
EOF
    chmod +x "$WORK/stub/drills/$s.sh"
done
chmod +x "$WORK/stub/verify.sh"

# stub binary-readback.sh: keys and probes, as far as the gate reads them
cat >"$WORK/stub/readback.sh" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$STUB_RECORD_DIR/readback.args"
case $1 in
    keys)
        case ${STUB_READBACK_KEYS:-pass} in
            pass) ;;
            nopurpose) echo "binary-readback: keys OK: $(basename "$2") stub"
                echo "binary-readback: keys: purpose not read for $(basename "$2") (built for darwin/arm64, this host is linux/amd64, so it cannot run here): stub"
                exit 0 ;;
            *) echo "binary-readback: keys DIFFER for $(basename "$2") stub" >&2; exit 1 ;;
        esac
        echo "binary-readback: keys OK: $(basename "$2") stub"
        case $(basename "$2") in keyorix_*) echo "binary-readback: keys purpose OK: $(basename "$2") trusts every update key for update only and every license key for license only (stub)" ;; esac ;;
    probes)
        [ "${STUB_READBACK_PROBES:-pass}" = pass ] || { echo "FAIL probe: update-2026.bundle (update key update-2026): bad signature stub" >&2; exit 1; }
        for f in "$3"/*; do
            n=$(basename "$f"); p=update
            case $n in *.token) p=license ;; esac
            printf 'probe\t%s\t%s\t%s\t%s\n' "$p" "${n%.*}" "$( (sha256sum "$f" 2>/dev/null || shasum -a 256 "$f") | cut -d' ' -f1)" "$n"
        done ;;
    *) exit 2 ;;
esac
EOF
chmod +x "$WORK/stub/readback.sh"
mkdir -p "$WORK/trust" "$WORK/probes"
echo 'update-2026=stub' >"$WORK/trust/update.pub"
echo 'license-2026=stub' >"$WORK/trust/license.pub"
echo 'bundle probe' >"$WORK/probes/update-2026.bundle"
echo 'token probe' >"$WORK/probes/license-2026.token"

# gate NAME [VAR=value ...] [-- rc-gate arguments]: runs the gate against the fixtures; sets GRC (exit
# status), GOUT (stdout file), REC (what the stubs recorded) and TSV
gate() {
    local name="$1"
    shift
    local -a envs=() probes=(--probes "$WORK/probes")
    [ -z "${NO_PROBES:-}" ] || probes=()
    while [ $# -gt 0 ] && [ "$1" != "--" ]; do envs+=("$1"); shift; done
    [ $# -eq 0 ] || shift
    REC="$WORK/rec-$name"
    GOUT="$WORK/out-$name.txt"
    TSV="$WORK/dir-$name/rc-gate-result.tsv"
    mkdir -p "$REC"
    GRC=0
    env PATH="$WORK/bin:$PATH" RC_GATE_AIRGAP_NETNS=none RC_GATE_AIRGAP_PORT=${RC_GATE_SELFTEST_PORT:-18493} RC_GATE_AIRGAP_DWELL=0 \
        RC_GATE_ASSET_BASE="$WORK/assets" RC_GATE_PLATFORM="${STUB_PLATFORM:-$PLAT}" RC_GATE_VERIFY_SCRIPT="$WORK/stub/verify.sh" \
        RC_GATE_DRILLS_DIR="$WORK/stub/drills" RC_GATE_RELEASES_JSON="$WORK/releases.json" \
        RC_GATE_PG_DSN_DIR="$WORK/pg" STUB_RECORD_DIR="$REC" DRILL_PG_DSN_FILE=/leak/must-not-reach-sqlite \
        RC_GATE_READBACK_SCRIPT="$WORK/stub/readback.sh" RC_GATE_TRUST_DIR="$WORK/trust" \
        ${envs[@]+"${envs[@]}"} \
        "$GATE" --dir "$WORK/dir-$name" ${probes[@]+"${probes[@]}"} "$@" >"$GOUT" 2>"$WORK/err-$name.txt" || GRC=$?
}
leg_status() { awk -F'\t' -v l="$1" '$1 == l { s = $2 } END { print s }' "$TSV"; } # LEG -> PASS|FAIL|SKIP|""
leg_detail() { awk -F'\t' -v l="$1" '$1 == l { s = $3 } END { print s }' "$TSV"; }
drills_started() { find "$REC" -name 'upgrade.*' -o -name 'backup-restore.*' | wc -l | tr -d ' '; }

# --- 1. green ---------------------------------------------------------------------------------------
gate green -- "$CAND"
rc=0
[ "$GRC" -eq 0 ] || rc=1
for leg in cosign download verify-release previous.checksum trust.readback trust.probe upgrade.sqlite upgrade.postgres backup-restore.sqlite backup-restore.postgres airgap.server binaries; do
    [ "$(leg_status "$leg")" = PASS ] || { echo "  $leg: '$(leg_status "$leg")'"; rc=1; }
done
grep -q '^RC GATE PASSED' "$GOUT" || rc=1
check "green: every leg PASS, exit 0 (exit $GRC)" "$rc"

rc=0
head -n 1 "$TSV" | grep -q "candidate=$CAND.previous=$PREV.platform=$PLAT" || { head -n 1 "$TSV"; rc=1; }
check "green: previous = newest FINAL below the candidate, in numeric order (v0.9.10, not v0.9.9, no draft, no pre-release)" "$rc"

rc=0
grep -qx "OLD=$WORK/dir-green/$PREV/keyorix-server_$PLAT" "$REC/upgrade.sqlite" || rc=1
grep -qx "NEW=$WORK/dir-green/$CAND/keyorix-server_$PLAT" "$REC/upgrade.sqlite" || rc=1
grep -qx "CLI=$WORK/dir-green/$CAND/keyorix_$PLAT" "$REC/upgrade.sqlite" || rc=1
check "green: DRILL_OLD_SERVER_BIN = previous server, DRILL_SERVER_BIN and DRILL_CLI_BIN = candidate" "$rc"

rc=0
grep -qx "PG=||" "$REC/upgrade.sqlite" || { cat "$REC/upgrade.sqlite"; rc=1; }
grep -qx "PG=||" "$REC/backup-restore.sqlite" || rc=1
grep -qx "PG=$WORK/pg/dsn1.txt||" "$REC/upgrade.postgres" || rc=1
grep -qx "PG=$WORK/pg/dsn2.txt|$WORK/pg/dsn3.txt|$WORK/pg/dsn4.txt" "$REC/backup-restore.postgres" || rc=1
check "green: PostgreSQL files per leg (1 | 2,3,4); the caller's DRILL_PG_DSN_FILE never reaches a SQLite leg" "$rc"

rc=0
grep -q -- "--assets-dir $WORK/dir-green/$CAND" "$REC/verify.args" || rc=1
grep -q -- "$CAND\$" "$REC/verify.args" || rc=1
check "green: verify-release runs on the downloaded candidate directory" "$rc"

# --- 2. red -----------------------------------------------------------------------------------------
gate red-drill STUB_MODE_upgrade_postgres=fail -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status upgrade.postgres)" = FAIL ] || rc=1
[ "$(leg_status backup-restore.postgres)" = PASS ] || rc=1
grep -q '^RC GATE FAILED' "$GOUT" || rc=1
leg_detail upgrade.postgres | grep -q 'stub boom' || rc=1
check "red: a failing drill leg is FAIL, exit 1, the other legs still run (exit $GRC)" "$rc"

gate red-verify STUB_VERIFY_RC=1 -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status verify-release)" = FAIL ] || rc=1
[ "$(drills_started)" = 0 ] || { echo "  a drill started after verify-release FAILED"; rc=1; }
[ "$(leg_status upgrade.sqlite)" = SKIP ] || rc=1
leg_detail upgrade.sqlite | grep -q 'verify-release FAILED' || rc=1
check "red: verify-release FAIL stops the gate before any drill starts (exit $GRC)" "$rc"

gate red-swap STUB_SWAP_CHECKSUMS=1 -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status verify-release)" = FAIL ] || rc=1
leg_detail verify-release | grep -q 'checksums.txt changed' || rc=1
[ "$(drills_started)" = 0 ] || { echo "  a drill started after checksums.txt changed under verify-release"; rc=1; }
check "red: checksums.txt changed while verify-release.sh ran is a verify-release FAIL, no drill starts (exit $GRC)" "$rc"

gate verify-incomplete STUB_VERIFY_RC=2 -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 0 ] || rc=1
[ "$(leg_status verify-release)" = SKIP ] || rc=1
leg_detail verify-release | grep -q 'release.signature.cosign' || rc=1
[ "$(leg_status upgrade.sqlite)" = PASS ] || rc=1
check "verify-release INCOMPLETE (exit 2) is a SKIP naming the checks, the drills still run, exit 0 (exit $GRC)" "$rc"

# a previous binary that was changed after download (the file is reused from the directory, then hashed)
mkdir -p "$WORK/dir-red-prev/$PREV"
cp "$WORK/assets/$PREV/checksums.txt" "$WORK/assets/$PREV/checksums.txt.sig" "$WORK/assets/$PREV/checksums.txt.pem" "$WORK/dir-red-prev/$PREV/"
cp "$WORK/assets/$PREV/keyorix_$PLAT" "$WORK/dir-red-prev/$PREV/"
{ cat "$WORK/assets/$PREV/keyorix-server_$PLAT"; echo "# flipped"; } >"$WORK/dir-red-prev/$PREV/keyorix-server_$PLAT"
gate red-prev -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status previous.checksum)" = FAIL ] || rc=1
[ "$(drills_started)" = 0 ] || { echo "  a drill started on a previous binary that fails its checksum"; rc=1; }
check "red: a previous binary that differs from its checksums.txt fails the gate before any drill (exit $GRC)" "$rc"

# a candidate whose checksums.txt names an asset the release does not have (real v0.96.3 checksums.txt)
mkdir -p "$WORK/assets/v0.96.3"
cp "$HERE/testdata/real-v0.96.3/assets/checksums.txt" "$HERE/testdata/real-v0.96.3/assets/checksums.txt.sig" "$HERE/testdata/real-v0.96.3/assets/checksums.txt.pem" "$WORK/assets/v0.96.3/"
gate red-missing -- v0.96.3 "$PREV"
rc=0
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status download)" = FAIL ] || rc=1
[ "$(drills_started)" = 0 ] || rc=1
leg_detail download | grep -q 'not available' || rc=1
check "red: a release without the assets its own checksums.txt lists fails at the download (real v0.96.3 checksums.txt, exit $GRC)" "$rc"

gate red-silent STUB_MODE_backup_restore_sqlite=silent -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status backup-restore.sqlite)" = FAIL ] || rc=1
leg_detail backup-restore.sqlite | grep -q 'neither' || rc=1
check "red: a drill that exits 0 without PASSED or SKIP is a FAIL (fail closed, exit $GRC)" "$rc"

# --- 2b. trust legs (TRUST-PROBE-1) ------------------------------------------------------------------
rc=0
grep -qx "keys $WORK/dir-green/$CAND/keyorix_$PLAT $WORK/trust" "$WORK/rec-green/readback.args" || { cat "$WORK/rec-green/readback.args"; rc=1; }
grep -qx "keys $WORK/dir-green/$CAND/keyorix-server_$PLAT $WORK/trust" "$WORK/rec-green/readback.args" || rc=1
grep -qx "probes $WORK/dir-green/$CAND/keyorix_$PLAT $WORK/probes $WORK/trust" "$WORK/rec-green/readback.args" || rc=1
check "green: trust.readback reads the candidate CLI and server, trust.probe verifies the probes with the candidate CLI" "$rc"

rc=0
TSV="$WORK/dir-green/rc-gate-result.tsv"
[ "$(grep -c '^# probe	' "$TSV")" = 2 ] || { grep '^# probe' "$TSV"; rc=1; }
grep -q "^# probe	license	license-2026	$(sha256_of "$WORK/probes/license-2026.token")	license-2026.token\$" "$TSV" || rc=1
grep -q "^# trust-keys	update.pub=$(sha256_of "$WORK/trust/update.pub")	license.pub=$(sha256_of "$WORK/trust/license.pub")\$" "$TSV" || rc=1
check "green: the result records the key-file hashes and one '# probe' row (purpose, id, sha256, file) per probe" "$rc"

NO_PROBES=1 gate red-noprobes -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status trust.probe)" = FAIL ] || rc=1
leg_detail trust.probe | grep -q 'no --probes DIR' || rc=1
[ "$(leg_status upgrade.sqlite)" = PASS ] || rc=1
check "red: no --probes DIR is a trust.probe FAIL, never a SKIP, exit 1 (exit $GRC)" "$rc"

gate red-probe STUB_READBACK_PROBES=fail -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status trust.probe)" = FAIL ] || rc=1
leg_detail trust.probe | grep -q 'bad signature' || rc=1
grep -q '^# probe' "$TSV" && { echo "  a failed probe leg recorded probe rows"; rc=1; }
check "red: a probe the candidate CLI does not verify is a trust.probe FAIL naming the reason, no probe row recorded (exit $GRC)" "$rc"

gate red-readback STUB_READBACK_KEYS=fail -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status trust.readback)" = FAIL ] || rc=1
leg_detail trust.readback | grep -q 'DIFFER' || rc=1
check "red: embedded keys that differ from the key files (or the wrong purpose) are a trust.readback FAIL (exit $GRC)" "$rc"

gate red-nopurpose STUB_READBACK_KEYS=nopurpose -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status trust.readback)" = FAIL ] || rc=1
leg_detail trust.readback | grep -q 'purpose not read' || rc=1
check "red: a readback that passed without reading the candidate CLI's key purpose is a trust.readback FAIL (exit $GRC)" "$rc"

rc=0
TSV="$WORK/dir-red-verify/rc-gate-result.tsv"
[ "$(leg_status trust.readback)" = FAIL ] || rc=1
[ "$(leg_status trust.probe)" = FAIL ] || rc=1
leg_detail trust.probe | grep -q 'not run: verify-release FAILED' || rc=1
[ ! -e "$WORK/rec-red-verify/readback.args" ] || { echo "  the downloaded CLI was run after verify-release FAILED"; rc=1; }
TSV="$WORK/dir-red-missing/rc-gate-result.tsv"
[ "$(leg_status trust.probe)" = FAIL ] || rc=1
check "red: a blocked gate (verify-release or download FAILED) makes both trust legs FAIL 'not run', no binary is run" "$rc"

# --- 3. SKIP ----------------------------------------------------------------------------------------
gate skip-pg RC_GATE_PG_DSN_DIR= -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 0 ] || rc=1
[ "$(leg_status upgrade.postgres)" = SKIP ] || rc=1
[ "$(leg_status backup-restore.postgres)" = SKIP ] || rc=1
leg_detail upgrade.postgres | grep -q 'RC_GATE_PG_DSN_DIR' || rc=1
[ ! -e "$REC/upgrade.postgres" ] || rc=1
grep -q '^RC GATE PASSED with 2 SKIP' "$GOUT" || rc=1
check "SKIP: no PostgreSQL directory gives two named SKIP legs, exit 0 (exit $GRC)" "$rc"

gate skip-strict RC_GATE_PG_DSN_DIR= -- --strict "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 2 ] || rc=1
grep -q '^RC GATE INCOMPLETE' "$GOUT" || rc=1
check "SKIP: --strict turns a SKIP into exit 2 (exit $GRC)" "$rc"

gate skip-whole STUB_MODE_upgrade_postgres=skip -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 0 ] || rc=1
[ "$(leg_status upgrade.postgres)" = SKIP ] || rc=1
leg_detail upgrade.postgres | grep -q 'SKIP postgres: stub has no database' || rc=1
check "SKIP: a drill that skips as a whole is a SKIP leg carrying the drill's reason (exit $GRC)" "$rc"

gate skip-partial STUB_MODE_backup_restore_postgres=partial -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 0 ] || rc=1
[ "$(leg_status backup-restore.postgres)" = PASS ] || rc=1
leg_detail backup-restore.postgres | grep -q 'partial SKIP: SKIP postgres: stub tamper leg' || rc=1
check "SKIP: a skipped sub-leg inside a PASSED drill stays visible in the detail (exit $GRC)" "$rc"

rm -f "$WORK/pg/dsn4.txt"
gate three-dsn -- "$CAND" "$PREV"
rc=0
grep -qx "PG=$WORK/pg/dsn2.txt|$WORK/pg/dsn3.txt|" "$REC/backup-restore.postgres" || { cat "$REC/backup-restore.postgres" 2>/dev/null; rc=1; }
check "without dsn4.txt backup-restore gets two PostgreSQL files (the drill reports its own tamper-leg SKIP)" "$rc"
printf 'postgres://u:p@127.0.0.1:5432/db4\n' >"$WORK/pg/dsn4.txt"

# --- 4. the REAL verify-release.sh -------------------------------------------------------------------
gate real-verify RC_GATE_VERIFY_SCRIPT="$HERE/verify-release.sh" RC_GATE_VERIFY_ARGS="--offline --no-cosign --no-gh --skip-images --skip-charts" -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status verify-release)" = FAIL ] || rc=1
leg_detail verify-release | grep -q 'release.assets' || rc=1
[ "$(drills_started)" = 0 ] || rc=1
check "the real verify-release.sh on a directory that is not a full release FAILs the gate, no drill starts (exit $GRC)" "$rc"

# the bundle is part of the gate (RELEASE-VERIFY-TAILS-2): --require-bundle by default for a candidate after
# v0.97.0, RC_GATE_VERIFY_ARGS only adds to it
rc=0
grep -q -- '--require-bundle' "$WORK/rec-green/verify.args" || { echo "  green: $(cat "$WORK/rec-green/verify.args")"; rc=1; }
[ -s "$WORK/dir-green/$CAND/checksums.txt.sigstore.json" ] || { echo "  the bundle was not downloaded with the candidate"; rc=1; }
gate bundle-args RC_GATE_VERIFY_ARGS="--skip-images --skip-charts" -- "$CAND" "$PREV"
grep -q -- '--require-bundle.*--skip-images --skip-charts' "$REC/verify.args" || { echo "  hook args: $(cat "$REC/verify.args")"; rc=1; }
check "the gate passes --require-bundle to verify-release.sh by default, RC_GATE_VERIFY_ARGS is added after it" "$rc"

# a 32-asset release (the v0.97.0 shape: no checksums.txt.sigstore.json) made as a candidate after v0.97.0. The
# REAL verify-release.sh runs through a wrapper that only takes the network out (the same flags the hook
# test above passes, but not through RC_GATE_VERIFY_ARGS, which a sign-off never uses)
CAND32=v1.0.0-rc.4
d32="$WORK/assets/$CAND32"
mkdir -p "$d32"
for b in keyorix keyorix-server keyorix-migrate; do
    for oa in linux_amd64 linux_arm64 darwin_amd64 darwin_arm64; do echo "${b}_${oa}"; done
done >"$WORK/names32"
echo keyorix-server-airgap_linux_amd64 >>"$WORK/names32"
echo keyorix-server-airgap_linux_arm64 >>"$WORK/names32"
sed 's/$/_sbom.cdx.json/' "$WORK/names32" >"$WORK/sboms32"
echo keyorix-server_frontend_sbom.cdx.json >>"$WORK/sboms32"
while IFS= read -r f; do printf 'x %s\n' "$f" >"$d32/$f"; done <"$WORK/names32"
while IFS= read -r f; do printf '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"x"}]}\n' >"$d32/$f"; done <"$WORK/sboms32"
while IFS= read -r f; do printf '%s  %s\n' "$(sha256_of "$d32/$f")" "$f"; done <"$WORK/names32" >"$d32/checksums.txt"
while IFS= read -r f; do printf '%s  %s\n' "$(sha256_of "$d32/$f")" "$f"; done <"$WORK/sboms32" >>"$d32/checksums.txt"
printf 'sig\n' >"$d32/checksums.txt.sig"
printf 'pem\n' >"$d32/checksums.txt.pem"
[ "$(find "$d32" -type f | wc -l | tr -d ' ')" = 32 ] || { echo "  fixture is not 32 files"; exit 1; }
cat >"$WORK/stub/real-verify.sh" <<EOF
#!/usr/bin/env bash
exec bash "$HERE/verify-release.sh" --offline --no-cosign --no-gh --skip-images --skip-charts "\$@"
EOF
chmod +x "$WORK/stub/real-verify.sh"
gate red-32 RC_GATE_VERIFY_SCRIPT="$WORK/stub/real-verify.sh" -- "$CAND32" "$PREV"
rc=0
[ "$GRC" -eq 1 ] || { echo "  exit $GRC"; rc=1; }
[ "$(leg_status verify-release)" = FAIL ] || { echo "  verify-release leg: '$(leg_status verify-release)'"; rc=1; }
leg_detail verify-release | grep -q 'release.signature.bundle' || { echo "  detail: $(leg_detail verify-release)"; rc=1; }
grep -q '^FAIL  *release.signature.bundle  *no checksums.txt.sigstore.json and --require-bundle' "$WORK/dir-red-32/verify-release.txt" || { echo "  bundle line missing in verify-release.txt"; rc=1; }
grep -q '^RC GATE FAILED' "$GOUT" || rc=1
[ "$(drills_started)" = 0 ] || rc=1
check "red: a 32-asset candidate (no checksums.txt.sigstore.json) after v0.97.0 FAILs the gate on release.signature.bundle, no drill starts (exit $GRC)" "$rc"

rc=0
(
    # shellcheck source=rc-gate.sh
    # shellcheck disable=SC1091
    source "$GATE"
    set +e
    for t in v0.98.0-rc.1 v0.97.1 v0.97.0.1 v1.0.0 not-a-tag v0.97; do
        candidate_needs_bundle "$t" || { echo "  $t must need the bundle"; exit 1; }
    done
    for t in v0.97.0 v0.97.0-rc.1 v0.96.3 v0.9.10; do
        candidate_needs_bundle "$t" && { echo "  $t must not need the bundle"; exit 2; }
    done
    exit 0
) || rc=$?
check "candidate_needs_bundle: after v0.97.0 (rc of a later version too) and unparsable tags need it, v0.97.0 and lower do not (exit $rc)" "$rc"

# --- 5. fetch_asset and pick_previous on their own ----------------------------------------------------
rc=0
(
    ptag="$PREV" # rc-gate.sh resets CAND and PREV when sourced
    # shellcheck source=rc-gate.sh
    # shellcheck disable=SC1091
    source "$GATE"
    set +e
    # shellcheck disable=SC2034 # read by fetch_asset
    ASSET_BASE="$WORK/assets"
    REFRESH=0
    d="$WORK/fetch"
    fetch_asset "$ptag" checksums.txt "$d" 2>/dev/null || exit 1
    [ -s "$d/checksums.txt" ] || exit 2
    echo changed >"$d/checksums.txt"
    fetch_asset "$ptag" checksums.txt "$d" 2>/dev/null || exit 3
    [ "$(cat "$d/checksums.txt")" = changed ] || exit 4 # reused, not downloaded again
    # shellcheck disable=SC2034 # read by fetch_asset
    REFRESH=1
    fetch_asset "$ptag" checksums.txt "$d" 2>/dev/null || exit 5
    [ "$(cat "$d/checksums.txt")" != changed ] || exit 6 # --refresh replaces it
    if fetch_asset "$ptag" no-such-asset "$d" 2>/dev/null; then exit 7; fi
    ls "$d"/*.part >/dev/null 2>&1 && exit 8 # no partial file left behind
    if fetch_asset "$ptag" ../x "$d" 2>/dev/null; then exit 9; fi
    exit 0
) || rc=$?
check "fetch_asset: copy, reuse, --refresh, missing asset leaves no .part, '../x' refused (exit $rc)" "$rc"

rc=0
(
    # shellcheck source=rc-gate.sh
    # shellcheck disable=SC1091
    source "$GATE"
    set +e
    [ "$(pick_previous v1.0.0 "$WORK/releases.json")" = v0.9.10 ] || exit 1
    [ "$(pick_previous v0.9.10 "$WORK/releases.json")" = v0.9.9 ] || exit 2
    if pick_previous v0.9.9 "$WORK/releases.json" >/dev/null; then exit 3; fi
    exit 0
) || rc=$?
check "pick_previous: a final candidate gets the next lower release, the oldest has none (exit $rc)" "$rc"

# --- 6. --check-result -------------------------------------------------------------------------------
HOOKED="$WORK/dir-green/rc-gate-result.tsv" # made through the fixture hooks, as every selftest run is
# clean_of FILE OUT: what a real run (no test hook set) would have written, so the accept/refuse
# cases below test --check-result alone; the hooks line is the only thing that differs
# (and the commit/worktree a real run in a clean git checkout records; the real ones are tested apart)
FAKE_COMMIT=0123456789abcdef0123456789abcdef01234567
clean_of() {
    awk -F'\t' -v c="$FAKE_COMMIT" 'BEGIN { OFS = "\t" } /^# hooks/ { print "# hooks", "none"; next } /^# commit/ { print "# commit", c; next } /^# worktree/ { print "# worktree", "clean"; next } { print }' "$1" >"$2"
}
GREEN="$WORK/green-clean.tsv"
clean_of "$HOOKED" "$GREEN"
chk() { # [--allow-skip] [--checksums FILE] FILE [CANDIDATE]
    local -a pre=()
    if [ "$1" = "--allow-skip" ]; then pre=(--allow-skip); shift; fi
    if [ "$1" = "--checksums" ]; then pre+=(--checksums "$2"); shift 2; fi
    if [ "$1" = "--commit" ]; then pre+=(--commit "$2"); shift 2; fi
    "$GATE" ${pre[@]+"${pre[@]}"} --check-result "$@" >"$WORK/chk.out" 2>"$WORK/chk.err"
}
rc=0
chk "$GREEN" "$CAND" || { cat "$WORK/chk.err"; rc=1; }
check "--check-result accepts a result made without test hooks for its candidate" "$rc"

rc=0
clean_of "$WORK/dir-red-drill/rc-gate-result.tsv" "$WORK/red-clean.tsv"
chk "$WORK/red-clean.tsv" "$CAND" && rc=1
check "--check-result refuses a result with a FAIL" "$rc"

rc=0
clean_of "$WORK/dir-skip-pg/rc-gate-result.tsv" "$WORK/skip-clean.tsv"
chk "$WORK/skip-clean.tsv" "$CAND" && rc=1
chk --allow-skip "$WORK/skip-clean.tsv" "$CAND" || rc=1
check "--check-result refuses a SKIP unless --allow-skip" "$rc"

rc=0
grep -v '^backup-restore.postgres' "$GREEN" >"$WORK/missing-leg.tsv"
chk "$WORK/missing-leg.tsv" "$CAND" && rc=1
check "--check-result refuses a result that lacks a leg" "$rc"

rc=0
chk "$GREEN" v9.9.9 && rc=1
check "--check-result refuses a result made for another candidate" "$rc"

# F-09/F-10: a result must say what it was produced with, and refuse what it cannot vouch for
rc=0
chk "$HOOKED" "$CAND" && { echo "  the hooked result was accepted"; rc=1; }
grep -q 'RC_GATE_ASSET_BASE' "$WORK/chk.err" || { echo "  refusal does not name the hook"; rc=1; }
check "--check-result refuses a result made through test hooks (F-10: ASSET_BASE + VERIFY_SCRIPT redirect)" "$rc"

rc=0
hl=$(grep '^# hooks' "$HOOKED" || true)
for h in RC_GATE_ASSET_BASE RC_GATE_VERIFY_SCRIPT RC_GATE_DRILLS_DIR RC_GATE_RELEASES_JSON RC_GATE_READBACK_SCRIPT RC_GATE_TRUST_DIR; do
    case $hl in *"$h="*) ;; *) echo "  $h not in: $hl"; rc=1 ;; esac
done
gate hook-args RC_GATE_VERIFY_ARGS=--skip-images -- "$CAND" "$PREV"
grep '^# hooks' "$TSV" | grep -q 'RC_GATE_VERIFY_ARGS=--skip-images' || { echo "  VERIFY_ARGS not recorded"; rc=1; }
check "the result records every hook that was set, with its value" "$rc"

rc=0
for h in RC_GATE_API_BASE RC_GATE_REPO; do
    gate "hook-$h" "$h=other/repo" -- "$CAND" "$PREV"
    grep '^# hooks' "$TSV" | grep -q "$h=" || { echo "  $h not recorded"; rc=1; }
done
check "the result records RC_GATE_API_BASE and a non-default RC_GATE_REPO too" "$rc"

rc=0
sed '/^# hooks/d' "$GREEN" >"$WORK/no-hooks-line.tsv"
chk "$WORK/no-hooks-line.tsv" "$CAND" && rc=1
check "--check-result refuses a result with no hooks line (fail closed: an old or edited file)" "$rc"

rc=0
want=$(sha256_of "$WORK/assets/$CAND/checksums.txt")
grep -q "^# checksums-sha256	$want\$" "$HOOKED" || { echo "  recorded: $(grep '^# checksums-sha256' "$HOOKED")"; rc=1; }
check "the result records the SHA-256 of the candidate's checksums.txt" "$rc"

rc=0
chk --checksums "$WORK/assets/$CAND/checksums.txt" "$GREEN" "$CAND" || { cat "$WORK/chk.err"; rc=1; }
{ cat "$WORK/assets/$CAND/checksums.txt"; echo "0000  extra"; } >"$WORK/other-checksums.txt"
chk --checksums "$WORK/other-checksums.txt" "$GREEN" "$CAND" && { echo "  another checksums.txt was accepted"; rc=1; }
chk --checksums "$WORK/no-such-file" "$GREEN" "$CAND" && { echo "  a missing checksums file was accepted"; rc=1; }
check "--check-result --checksums FILE accepts the same checksums.txt, refuses another or a missing one" "$rc"

rc=0
sed '/^# checksums-sha256/d' "$GREEN" >"$WORK/no-sum.tsv"
chk "$WORK/no-sum.tsv" "$CAND" && rc=1
awk -F'\t' 'BEGIN { OFS = "\t" } /^# checksums-sha256/ { $2 = "nothex" } { print }' "$GREEN" >"$WORK/bad-sum.tsv"
chk "$WORK/bad-sum.tsv" "$CAND" && rc=1
check "--check-result refuses a result without a (well-formed) candidate checksum" "$rc"

# TRUST-PROBE-1: the probe leg and its records are required for sign-off
rc=0
for leg in trust.readback trust.probe; do
    grep -v "^$leg	" "$GREEN" >"$WORK/no-$leg.tsv"
    chk "$WORK/no-$leg.tsv" "$CAND" && { echo "  accepted without $leg"; rc=1; }
done
clean_of "$WORK/dir-red-noprobes/rc-gate-result.tsv" "$WORK/noprobes-clean.tsv"
chk --allow-skip "$WORK/noprobes-clean.tsv" "$CAND" && { echo "  accepted a run without probes"; rc=1; }
check "--check-result refuses a result without a trust leg, or made without probes (even with --allow-skip)" "$rc"

rc=0
grep -v '^# probe	' "$GREEN" >"$WORK/no-probe-rows.tsv"
chk "$WORK/no-probe-rows.tsv" "$CAND" && { echo "  accepted with no probe rows"; rc=1; }
grep -v '^# probe	license	' "$GREEN" >"$WORK/update-only.tsv"
chk "$WORK/update-only.tsv" "$CAND" && { echo "  accepted with update probes only"; rc=1; }
awk -F'\t' 'BEGIN { OFS = "\t" } $1 == "# probe" { $4 = "nothex" } { print }' "$GREEN" >"$WORK/bad-probe-row.tsv"
chk "$WORK/bad-probe-row.tsv" "$CAND" && { echo "  accepted a malformed probe row"; rc=1; }
grep -v '^# trust-keys' "$GREEN" >"$WORK/no-trust-keys.tsv"
chk "$WORK/no-trust-keys.tsv" "$CAND" && { echo "  accepted with no trust-keys line"; rc=1; }
awk -F'\t' 'BEGIN { OFS = "\t" } $1 == "# trust-keys" { $2 = "update.pub=missing" } { print }' "$GREEN" >"$WORK/missing-key-file.tsv"
chk "$WORK/missing-key-file.tsv" "$CAND" && { echo "  accepted with a missing update.pub"; rc=1; }
check "--check-result refuses a result without probe rows, without a license probe, with a malformed row, or without the key-file hashes" "$rc"

rc=0
chk_probes() { "$GATE" --probes "$1" --check-result "$2" "$CAND" >"$WORK/chk.out" 2>"$WORK/chk.err"; }
chk_probes "$WORK/probes" "$GREEN" || { cat "$WORK/chk.err"; rc=1; }
cp -R "$WORK/probes" "$WORK/probes-changed"
echo 'another signature' >>"$WORK/probes-changed/update-2026.bundle"
chk_probes "$WORK/probes-changed" "$GREEN" && { echo "  accepted another probe file"; rc=1; }
cp -R "$WORK/probes" "$WORK/probes-extra"
echo 'x' >"$WORK/probes-extra/update-2027.bundle"
chk_probes "$WORK/probes-extra" "$GREEN" && { echo "  accepted a directory with an unverified probe"; rc=1; }
chk_probes "$WORK/no-such-dir" "$GREEN" && { echo "  accepted a missing directory"; rc=1; }
check "--check-result --probes DIR accepts the probes that were verified, refuses a changed, an extra or a missing one" "$rc"

rc=0
printf 'leg\tstatus\tdetail\nupgrade.sqlite\tPASS\tx\n' >"$WORK/not-a-result.tsv"
chk "$WORK/not-a-result.tsv" && rc=1
check "--check-result refuses a file that is not an rc-gate result" "$rc"

# --- 8. the Linux leg (RC-GATE-LINUX-1) ---------------------------------------------------------------
# 8a. the result says what was checked out and which binaries were drilled
rc=0
want_air=$(sha256_of "$WORK/assets/$CAND/keyorix-server-airgap_$PLAT")
want_srv=$(sha256_of "$WORK/assets/$CAND/keyorix-server_$PLAT")
want_cli=$(sha256_of "$WORK/assets/$CAND/keyorix_$PLAT")
want_prev=$(sha256_of "$WORK/assets/$PREV/keyorix-server_$PLAT")
for want in "candidate-airgap-server	keyorix-server-airgap_$PLAT	$want_air" "candidate-server	keyorix-server_$PLAT	$want_srv" \
    "candidate-cli	keyorix_$PLAT	$want_cli" "previous-server	keyorix-server_$PLAT	$want_prev"; do
    grep -qxF "# binary	$want" "$HOOKED" || { echo "  missing in the result: $want"; rc=1; }
done
check "the result records the SHA-256 of every binary drilled (candidate server, CLI, air-gapped server, previous server)" "$rc"

rc=0
if git -C "$HERE" rev-parse HEAD >/dev/null 2>&1; then
    head_sha=$(git -C "$HERE" rev-parse HEAD)
    grep -qx "# commit	$head_sha" "$HOOKED" || { echo "  recorded: $(grep '^# commit' "$HOOKED")"; rc=1; }
    grep -qE '^# worktree	(clean|modified)$' "$HOOKED" || rc=1
else
    echo "  (not a git checkout: only the 'unknown' path is checked)"
    grep -qx "# commit	unknown" "$HOOKED" || rc=1
fi
check "the result records the commit that was checked out, and whether its tracked files were modified" "$rc"

# 8b. --check-result: the platform, with the reason
rc=0
gate darwin RC_GATE_PLATFORM=darwin_arm64 -- "$CAND3" "$PREV3"
[ "$GRC" -eq 0 ] || { echo "  the darwin gate run itself exited $GRC"; grep -v '^PASS' "$GOUT" | head -n 12; head -n 5 "$WORK/err-darwin.txt"; rc=1; }
head -n 1 "$TSV" | grep -q 'platform=darwin_arm64' || rc=1
[ "$(leg_status airgap.server)" = SKIP ] || rc=1
leg_detail airgap.server | grep -q 'Linux binary' || rc=1
clean_of "$TSV" "$WORK/darwin-clean.tsv"
chk "$WORK/darwin-clean.tsv" "$CAND3" && { echo "  a darwin result was accepted"; rc=1; }
grep -q 'macOS' "$WORK/chk.err" && grep -q 'linux_amd64' "$WORK/chk.err" && grep -q 'air-gapped' "$WORK/chk.err" || { echo "  refusal text: $(cat "$WORK/chk.err")"; rc=1; }
check "--check-result refuses a darwin result and says why (no binary a customer installs was drilled)" "$rc"

rc=0
sed 's/platform=linux_amd64/platform=linux_arm64/' "$GREEN" >"$WORK/arm64.tsv"
chk "$WORK/arm64.tsv" "$CAND" && rc=1
grep -q "platform 'linux_arm64'\|platform linux_arm64" "$WORK/chk.err" || { cat "$WORK/chk.err"; rc=1; }
sed 's/platform=linux_amd64\t//; s/\tplatform=linux_amd64//' "$GREEN" | awk 'NR == 1 { gsub(/\tplatform=[^\t]*/, "") } { print }' >"$WORK/noplat.tsv"
chk "$WORK/noplat.tsv" "$CAND" && rc=1
check "--check-result refuses linux_arm64 and a header with no platform (only linux_amd64 signs off)" "$rc"

rc=0
(
    # shellcheck source=rc-gate.sh
    # shellcheck disable=SC1091
    source "$GATE"
    set +e
    # a platform value other than this host's is a test hook; the host's own value is not
    other=$(RC_GATE_PLATFORM=nowhere_nothing hooks_in_use)
    case $other in *RC_GATE_PLATFORM=nowhere_nothing*) ;; *) echo "  other platform not a hook: $other"; exit 1 ;; esac
    own=$(RC_GATE_PLATFORM=$(detect_platform) hooks_in_use)
    [ "${own% }" = none ] || { echo "  the host's own platform counted as a hook: $own"; exit 2; }
    net=$(RC_GATE_AIRGAP_NETNS=none hooks_in_use)
    case $net in *RC_GATE_AIRGAP_NETNS=none*) ;; *) echo "  RC_GATE_AIRGAP_NETNS not recorded: $net"; exit 3 ;; esac
    refuse=$(RC_GATE_AIRGAP_REFUSE_SECS=3 hooks_in_use)
    case $refuse in *RC_GATE_AIRGAP_REFUSE_SECS=3*) ;; *) echo "  RC_GATE_AIRGAP_REFUSE_SECS not recorded: $refuse"; exit 4 ;; esac
) || rc=$?
check "RC_GATE_PLATFORM (other than the host's own), RC_GATE_AIRGAP_NETNS and RC_GATE_AIRGAP_REFUSE_SECS are recorded as hooks (exit $rc)" "$rc"

# 8c. --check-result: the commit
rc=0
sed '/^# commit/d' "$GREEN" >"$WORK/no-commit.tsv"
chk "$WORK/no-commit.tsv" "$CAND" && { echo "  no commit line accepted"; rc=1; }
awk -F'\t' 'BEGIN { OFS = "\t" } /^# commit/ { $2 = "unknown" } { print }' "$GREEN" >"$WORK/unknown-commit.tsv"
chk "$WORK/unknown-commit.tsv" "$CAND" && { echo "  commit unknown accepted"; rc=1; }
awk -F'\t' 'BEGIN { OFS = "\t" } /^# commit/ { $2 = "abc123" } { print }' "$GREEN" >"$WORK/short-commit.tsv"
chk "$WORK/short-commit.tsv" "$CAND" && { echo "  an abbreviated commit accepted"; rc=1; }
check "--check-result refuses a result with no commit, 'unknown' or a malformed one" "$rc"

rc=0
awk -F'\t' 'BEGIN { OFS = "\t" } /^# worktree/ { $2 = "modified" } { print }' "$GREEN" >"$WORK/modified.tsv"
chk "$WORK/modified.tsv" "$CAND" && { echo "  a modified worktree accepted"; rc=1; }
grep -q 'modified' "$WORK/chk.err" || rc=1
sed '/^# worktree/d' "$GREEN" >"$WORK/no-worktree.tsv"
chk "$WORK/no-worktree.tsv" "$CAND" && { echo "  no worktree line accepted"; rc=1; }
check "--check-result refuses a result made from a modified checkout or with no worktree line" "$rc"

rc=0
chk --commit "$FAKE_COMMIT" "$GREEN" "$CAND" || { cat "$WORK/chk.err"; rc=1; }
"$GATE" --commit ffffffffffffffffffffffffffffffffffffffff --check-result "$GREEN" "$CAND" >/dev/null 2>"$WORK/chk.err" && { echo "  another commit accepted"; rc=1; }
grep -q "$FAKE_COMMIT" "$WORK/chk.err" || rc=1
"$GATE" --commit abc --check-result "$GREEN" "$CAND" >/dev/null 2>&1 && { echo "  a short --commit accepted"; rc=1; }
check "--check-result --commit SHA accepts that commit, refuses another, and refuses a SHA that is not 40 hex digits" "$rc"

# 8d. --check-result: the binaries
rc=0
for role in candidate-server candidate-cli candidate-airgap-server previous-server; do
    grep -v "^# binary	$role	" "$GREEN" >"$WORK/no-bin.tsv"
    chk "$WORK/no-bin.tsv" "$CAND" && { echo "  accepted without $role"; rc=1; }
    grep -q "$role" "$WORK/chk.err" || { echo "  refusal does not name $role"; rc=1; }
done
awk -F'\t' 'BEGIN { OFS = "\t" } $1 == "# binary" && $2 == "candidate-cli" { $4 = "nothex" } { print }' "$GREEN" >"$WORK/bad-bin.tsv"
chk "$WORK/bad-bin.tsv" "$CAND" && { echo "  a malformed binary hash accepted"; rc=1; }
check "--check-result refuses a result that lacks a binary line (any of the four) or has a malformed hash" "$rc"

rc=0
chk --checksums "$WORK/assets/$CAND/checksums.txt" "$GREEN" "$CAND" || { cat "$WORK/chk.err"; rc=1; }
for role in candidate-server candidate-cli candidate-airgap-server; do
    awk -F'\t' -v r="$role" 'BEGIN { OFS = "\t" } $1 == "# binary" && $2 == r { $4 = "0000000000000000000000000000000000000000000000000000000000000000" } { print }' "$GREEN" >"$WORK/other-bin.tsv"
    chk --checksums "$WORK/assets/$CAND/checksums.txt" "$WORK/other-bin.tsv" "$CAND" && { echo "  $role with a hash the release does not publish accepted"; rc=1; }
    grep -q "$role" "$WORK/chk.err" || rc=1
done
check "--check-result --checksums refuses a drilled candidate binary whose hash is not the published one (server, CLI, air-gapped)" "$rc"

# the recorded binary name is bound to the sign-off platform: an arm64 name with that file's own published hash is no sign-off
rc=0
for role in candidate-server candidate-cli candidate-airgap-server; do
    # the release publishes the arm64 file under the very hash the amd64 binary has, so only the name can give it away
    armname=$(awk -F'\t' -v r="$role" '$1 == "# binary" && $2 == r { n = $3 } END { sub(/_linux_amd64$/, "_linux_arm64", n); print n }' "$GREEN")
    armsum=$(awk -F'\t' -v r="$role" '$1 == "# binary" && $2 == r { s = $4 } END { print s }' "$GREEN")
    case $armname in *_linux_arm64) ;; *) echo "  fixture has no _linux_amd64 name for $role"; rc=1; continue ;; esac
    { cat "$WORK/assets/$CAND/checksums.txt"; printf '%s  %s\n' "$armsum" "$armname"; } >"$WORK/arm-checksums.txt"
    awk -F'\t' -v r="$role" -v n="$armname" -v c="$(sha256_of "$WORK/arm-checksums.txt")" 'BEGIN { OFS = "\t" } $1 == "# binary" && $2 == r { $3 = n } $1 == "# checksums-sha256" { $2 = c } { print }' "$GREEN" >"$WORK/arm-name.tsv"
    chk --checksums "$WORK/arm-checksums.txt" "$WORK/arm-name.tsv" "$CAND" && { echo "  $role named as an arm64 binary accepted"; rc=1; }
    grep -q "not bound to the sign-off platform" "$WORK/chk.err" || { echo "  refusal is not the name binding: $(head -n 1 "$WORK/chk.err")"; rc=1; }
done
check "--check-result --checksums refuses a candidate binary recorded under another platform's name (server, CLI, air-gapped)" "$rc"

# 8e. cosign
gate cosign-v2 STUB_COSIGN_VERSION=v2.5.2 -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status cosign)" = FAIL ] || rc=1
leg_detail cosign | grep -q 'older than v3' || rc=1
grep -q '^RC GATE FAILED' "$GOUT" || rc=1
clean_of "$TSV" "$WORK/cosign-v2-clean.tsv"
chk --allow-skip "$WORK/cosign-v2-clean.tsv" "$CAND" && { echo "  cosign FAIL accepted under --allow-skip"; rc=1; }
check "cosign 2.x is a FAIL leg, the gate FAILS (exit $GRC), and --allow-skip does not excuse it" "$rc"

gate cosign-unreadable STUB_COSIGN_VERSION=none -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status cosign)" = FAIL ] || rc=1
leg_detail cosign | grep -q 'cannot read the version' || rc=1
check "a cosign whose version cannot be read is a FAIL leg (exit $GRC)" "$rc"

gate cosign-3 STUB_COSIGN_VERSION=v3.1.0 -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 0 ] || rc=1
[ "$(leg_status cosign)" = PASS ] || rc=1
leg_detail cosign | grep -q 'v3.1.0' || rc=1
check "cosign v3.1.0 is a PASS naming the version (exit $GRC)" "$rc"

rc=0
(
    # shellcheck source=rc-gate.sh
    # shellcheck disable=SC1091
    source "$GATE"
    set +e
    have() { [ "$1" != cosign ] && command -v "$1" >/dev/null 2>&1; } # as if cosign were not installed
    TSV="$WORK/cosign-missing.tsv"
    : >"$TSV"
    cosign_leg >"$WORK/cosign-missing.out"
    awk -F'\t' '$1 == "cosign" && $2 == "FAIL" && $3 ~ /not installed/ { f = 1 } END { exit !f }' "$TSV"
) || rc=$?
check "cosign not installed is a FAIL leg, not a SKIP (exit $rc)" "$rc"

rc=0
sed '/^cosign	/d' "$GREEN" >"$WORK/no-cosign-leg.tsv"
chk "$WORK/no-cosign-leg.tsv" "$CAND" && rc=1
check "--check-result refuses a result that has no cosign leg (an older gate)" "$rc"

# 8f. the air-gapped server leg (the stub fixture; no namespace, see 8g for the real one)
airgap_case() { # NAME MODE DETAIL-PATTERN
    local nm=$1 mode=$2 pat=$3
    airgap_mode "$mode"
    # the stubs that accept a config they must refuse serve forever: bound the wait (the real gate waits 30 s)
    export RC_GATE_AIRGAP_REFUSE_SECS=3
    gate "airgap-$nm" -- "$CAND" "$PREV"
    local r=0
    [ "$GRC" -eq 1 ] || r=1
    [ "$(leg_status airgap.server)" = FAIL ] || r=1
    leg_detail airgap.server | grep -q "$pat" || { echo "  detail: $(leg_detail airgap.server)"; r=1; }
    [ "$r" = 0 ] || echo "  mode=$mode exit=$GRC status=$(leg_status airgap.server)"
    grep -q '^RC GATE FAILED' "$GOUT" || r=1
    [ "$(leg_status upgrade.sqlite)" = PASS ] || r=1
    unset RC_GATE_AIRGAP_REFUSE_SECS
    airgap_mode good
    return "$r"
}
rc=0; airgap_case autocert accept-autocert 'refuses.autocert' || rc=1
check "airgap.server FAILs a server that accepts ACME auto_cert (exit $GRC)" "$rc"
rc=0; airgap_case kms accept-kms 'refuses.cloud-kms' || rc=1
check "airgap.server FAILs a server that accepts a cloud KMS key provider (exit $GRC)" "$rc"
rc=0; airgap_case noboot no-boot 'starts' || rc=1
check "airgap.server FAILs a server that does not come up on /health (exit $GRC)" "$rc"
rc=0; airgap_case noversion no-version 'starts: --version' || rc=1
check "airgap.server FAILs a server whose --version fails (exit $GRC)" "$rc"

rm -f "$AIRGAP_MODE_FILE.enc-optout"
gate airgap-green -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 0 ] || rc=1
leg_detail airgap.server | grep -q 'refuses.autocert: ACME auto_cert refused, exit 78' || rc=1
leg_detail airgap.server | grep -q 'refuses.cloud-kms' || rc=1
leg_detail airgap.server | grep -q 'NOT ISOLATED' || rc=1
check "airgap.server PASS names what it checked; without the namespace it says egress was NOT measured (exit $GRC)" "$rc"

# Encryption off without the opt-out (storage.encryption.insecure_disable_encryption_at_rest) is refused by the
# real server with exit 78, and the stub refuses it the same way. The gate's probe configs run with encryption
# off, so they must carry the opt-out: (a) the green run above shows the stub saw it, (b) a copy of the gate
# without the opt-out is reported as a FAIL that shows the refusal, not as a pass.
rc=0
[ -f "$AIRGAP_MODE_FILE.enc-optout" ] || { echo "  the stub never saw the opt-out in a probe config"; rc=1; }
check "airgap.server: the probe configs that run with encryption off carry the explicit opt-out (the stub refuses them with exit 78 otherwise)" "$rc"

# the broken copy keeps SELF_DIR (so REPO_ROOT and the sibling scripts resolve) and SELF (the probe re-runs the script)
NOOPT_GATE="$WORK/rc-gate-no-optout.sh"
cat >"$WORK/no-optout.sed" <<'EOF'
s|\$'    insecure_disable_encryption_at_rest: true\\n'|""|g
EOF
sed -f "$WORK/no-optout.sed" -e "s|^SELF_DIR=.*|SELF_DIR=$HERE|" -e "s|^SELF=.*|SELF=$NOOPT_GATE|" "$GATE" >"$NOOPT_GATE"
chmod +x "$NOOPT_GATE"
rc=0
if grep -q insecure_disable_encryption_at_rest "$NOOPT_GATE"; then echo "  could not strip the opt-out from the gate copy: the probe config text changed, update this case"; rc=1; fi
GATE_REAL="$GATE"
GATE="$NOOPT_GATE"
export RC_GATE_AIRGAP_REFUSE_SECS=3
gate airgap-no-optout -- "$CAND" "$PREV"
unset RC_GATE_AIRGAP_REFUSE_SECS
GATE="$GATE_REAL"
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status airgap.server)" = FAIL ] || rc=1
leg_detail airgap.server | grep -q 'insecure_disable_encryption_at_rest' || { echo "  detail: $(leg_detail airgap.server)"; rc=1; }
grep -q '^RC GATE FAILED' "$GOUT" || rc=1
check "airgap.server FAILs, naming the opt-out, when the probe config runs with encryption off and no opt-out (the server's exit 78 refusal; exit $GRC)" "$rc"

mkdir -p "$WORK/dir-airgap-sum/$CAND"
cp "$WORK/assets/$CAND/"* "$WORK/dir-airgap-sum/$CAND/"
{ cat "$WORK/assets/$CAND/keyorix-server-airgap_$PLAT"; echo "# flipped"; } >"$WORK/dir-airgap-sum/$CAND/keyorix-server-airgap_$PLAT"
gate airgap-sum -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status airgap.server)" = FAIL ] || rc=1
leg_detail airgap.server | grep -q 'differs from the checksums.txt' || rc=1
check "airgap.server FAILs a binary that differs from checksums.txt, and does not run it (exit $GRC)" "$rc"
rm -rf "$WORK/dir-airgap-sum"

gate airgap-unpublished -- "$CAND2" "$PREV"
rc=0
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status airgap.server)" = FAIL ] || rc=1
leg_detail airgap.server | grep -q 'lists no keyorix-server-airgap_' || rc=1
check "airgap.server FAILs a candidate that publishes no air-gapped server for the platform (exit $GRC)" "$rc"

rc=0
sed '/^airgap.server	/d' "$GREEN" >"$WORK/no-airgap-leg.tsv"
chk "$WORK/no-airgap-leg.tsv" "$CAND" && rc=1
check "--check-result refuses a result that has no airgap.server leg" "$rc"

# a port that already answers /health would make "it starts" prove nothing
mkdir -p "$WORK/busy" && : >"$WORK/busy/health"
python3 -m http.server 18494 --bind 127.0.0.1 --directory "$WORK/busy" >/dev/null 2>&1 &
busy_pid=$!
# Wait until the busy server really answers (a fixed sleep lost to a slow python start on a
# loaded machine: the gate then saw a free port and started its own server on it).
busy_up=0
for _ in $(seq 1 60); do
    if curl --noproxy '*' -fsS -m 2 -o /dev/null "http://127.0.0.1:18494/health" 2>/dev/null; then busy_up=1; break; fi
    sleep 0.5
done
[ "$busy_up" -eq 1 ] || echo "  the busy-port stand-in never answered /health on 127.0.0.1:18494 within 30 s"
gate airgap-busy RC_GATE_AIRGAP_PORT=18494 -- "$CAND" "$PREV"
kill "$busy_pid" 2>/dev/null || true
wait "$busy_pid" 2>/dev/null || true
rc=0
[ "$GRC" -eq 1 ] || rc=1
leg_detail airgap.server | grep -q 'already answers' || { echo "  detail: $(leg_detail airgap.server)"; rc=1; }
check "airgap.server FAILs when the probe port already answers /health (exit $GRC)" "$rc"

# 8g. the same leg in a real network namespace (Linux with unshare and unprivileged user namespaces, or root)
if [ "$(uname -s)" = Linux ] && command -v unshare >/dev/null && command -v ip >/dev/null && command -v python3 >/dev/null && { [ "$(id -u)" = 0 ] && unshare -n true 2>/dev/null || unshare -Urn true 2>/dev/null; }; then
    gate netns-green RC_GATE_AIRGAP_NETNS= RC_GATE_AIRGAP_DWELL=1 -- "$CAND" "$PREV"
    rc=0
    [ "$GRC" -eq 0 ] || { echo "  exit $GRC: $(leg_detail airgap.server)"; rc=1; }
    leg_detail airgap.server | grep -q 'no outbound attempt' || rc=1
    leg_detail airgap.server | grep -q 'the witness works' || rc=1
    leg_detail airgap.server | grep -q 'by address and by hostname' || rc=1
    check "airgap.server in a real loopback-only namespace: PASS, the control dials (by address and by hostname) move the counter, the server's run does not" "$rc"

    airgap_mode dial-out
    gate netns-dial RC_GATE_AIRGAP_NETNS= -- "$CAND" "$PREV"
    airgap_mode good
    rc=0
    [ "$GRC" -eq 1 ] || rc=1
    [ "$(leg_status airgap.server)" = FAIL ] || rc=1
    leg_detail airgap.server | grep -q 'egress: the server tried to reach a non-loopback address' || { echo "  detail: $(leg_detail airgap.server)"; rc=1; }
    check "airgap.server in a real namespace FAILs a server that dials out while it boots (exit $GRC)" "$rc"

    # a phone-home by hostname: with a loopback resolver on the host (systemd-resolved 127.0.0.53, dnsmasq) the
    # lookup never leaves lo unless the probe replaces /etc/resolv.conf; on record: the host's own resolver
    echo "  host resolver: $(grep '^nameserver' /etc/resolv.conf 2>/dev/null | tr '\n' ' ')"
    airgap_mode dial-name
    gate netns-dial-name RC_GATE_AIRGAP_NETNS= -- "$CAND" "$PREV"
    airgap_mode good
    rc=0
    [ "$GRC" -eq 1 ] || rc=1
    [ "$(leg_status airgap.server)" = FAIL ] || rc=1
    leg_detail airgap.server | grep -q 'egress: the server tried to reach a non-loopback address' || { echo "  detail: $(leg_detail airgap.server)"; rc=1; }
    check "airgap.server in a real namespace FAILs a server that phones home by hostname, whatever resolver the host uses (exit $GRC)" "$rc"
else
    echo "SKIP: 8g real network namespace cases (need Linux, unshare, ip, python3 and root or unprivileged user namespaces): run them on the e2e VM"
fi

# 8h. a binary that changes while the gate runs
gate swap-bin STUB_SWAP_BIN=1 -- "$CAND" "$PREV"
rc=0
[ "$GRC" -eq 1 ] || rc=1
[ "$(leg_status binaries)" = FAIL ] || rc=1
leg_detail binaries | grep -q 'candidate-server' || rc=1
check "a drilled binary that changes during the run is a FAIL of the binaries leg (exit $GRC)" "$rc"

# a failed download or verify skips the new legs by name, and --check-result still refuses
rc=0
[ "$(leg_status airgap.server)" = FAIL ] || true
gate red-verify2 STUB_VERIFY_RC=1 -- "$CAND" "$PREV"
[ "$(leg_status airgap.server)" = SKIP ] || rc=1
[ "$(leg_status binaries)" = SKIP ] || rc=1
check "when verify-release fails the airgap.server and binaries legs are named SKIPs (no binary was run)" "$rc"

[ "$FAILS" -eq 0 ] || { echo "rc-gate selftest: $FAILS case(s) failed"; exit 1; }
echo "rc-gate selftest: all cases green"
