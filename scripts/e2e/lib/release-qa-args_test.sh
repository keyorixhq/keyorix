#!/usr/bin/env bash
# Tests for the binary-argument handling of scripts/release-qa/scenario1.sh and
# scenario23_sqlite.sh (#5166). Run: scripts/e2e/lib/release-qa-args_test.sh
#
# Both scripts cd into their work dir before the first binary call, so a
# relative <server-bin> used to fail with "No such file or directory". The test
# hands each script RELATIVE paths to fake binaries and checks the fake server
# was exec'd by an absolute path, and that `admin init --help` containing --dev
# is detected (the fake's help is long, to exercise the capture, not a pipe).
# No real server or CLI is started: the fake server fails `admin init`, which
# ends the script right after the argument handling. Exits non-zero on the
# first failed assertion.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
QA="$HERE/../../release-qa"

TMPDIR_T="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_T"' EXIT

fails=0
check() { # check DESC CONDITION-EXIT-CODE
    if [ "$2" = 0 ]; then
        echo "ok   - $1"
    else
        echo "FAIL - $1" >&2
        fails=$((fails + 1))
    fi
}

mkdir -p "$TMPDIR_T/bin"
cat > "$TMPDIR_T/bin/fake-server" <<'EOF'
#!/bin/sh
echo "$0 $*" >> "$FAKE_LOG"
case "$*" in
*--help*)
    i=0
    while [ "$i" -lt 2000 ]; do echo "padding line $i"; i=$((i + 1)); done
    echo "      --dev    write the DEV-ONLY config"
    exit 0
    ;;
esac
exit 1
EOF
printf '#!/bin/sh\nexit 0\n' > "$TMPDIR_T/bin/fake-cli"
chmod +x "$TMPDIR_T/bin/fake-server" "$TMPDIR_T/bin/fake-cli"

for script in scenario1.sh scenario23_sqlite.sh; do
    log="$TMPDIR_T/$script.log"
    out="$TMPDIR_T/$script.out"
    : > "$log"
    rc=0
    # Relative paths (binaries and work dir), the caller's cwd being the dir that holds bin/.
    (cd "$TMPDIR_T" && FAKE_LOG="$log" bash "$QA/$script" bin/fake-server bin/fake-cli "work-$script") > "$out" 2>&1 || rc=$?

    # The fake fails `admin init`, so the script must exit non-zero ...
    r=0; [ "$rc" != 0 ] || r=1
    check "$script: exits non-zero when admin init fails" "$r"
    # ... and say so, not "No such file or directory".
    r=0; grep -q 'admin init exited non-zero' "$out" || r=1
    check "$script: reaches admin init with a relative server-bin" "$r"
    r=0; ! grep -q 'No such file or directory' "$out" || r=1
    check "$script: no 'No such file or directory'" "$r"
    # Every recorded invocation used the absolute path.
    r=0; [ -s "$log" ] || r=1
    check "$script: the fake server was invoked" "$r"
    r=0; ! grep -v '^/' "$log" | grep -q . || r=1
    check "$script: server-bin was exec'd by an absolute path" "$r"
    # --dev from the (long) help text was detected.
    r=0; grep -q 'admin init --dev --config' "$log" || r=1
    check "$script: --dev detected from a long help text" "$r"
done

[ "$fails" = 0 ] || { echo "$fails check(s) failed" >&2; exit 1; }
echo "all release-qa argument checks passed"
