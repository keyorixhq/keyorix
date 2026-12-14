#!/usr/bin/env bash
# selftest.sh: checks the two safety helpers of the proof harness against fixtures, red and green.
#
#   scripts/airgap-proof/selftest.sh
#
#  - checksum-names.sh: a good checksums.txt is accepted; hostile ones (path traversal, an absolute
#    path, a subdirectory, a leading dash, a malformed line, an empty file) are refused with
#    nothing printed on stdout.
#  - redact-transcript.sh: the TOTP secret, the otpauth secret= value and every recovery code are
#    gone from a sample transcript, the other lines are unchanged, and a second pass changes nothing.
#    Red side: the raw sample does hold those secrets, and a redactor with its recovery-code rule
#    removed leaves them behind, so the leak check demonstrably fires.
#  - the ABA selftests of the connected half run last, each as its own script: verify-signed-checksums-selftest.sh
#    (checksums.txt is read once) and prepare-connected-copy-selftest.sh (every binary is hashed as a
#    private copy and only that copy is run, bundled and carried).
# Exit 0 only when every check passed. Needs bash, sed, grep, diff, mktemp, shasum, cmp.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
T=$HERE/testdata
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
fail=0
ok() { printf 'ok   %s\n' "$*"; }
bad() { printf 'FAIL %s\n' "$*"; fail=1; }

# --- checksum-names.sh ---
if out=$("$HERE/checksum-names.sh" "$T/checksums-good.txt" 2>/dev/null) &&
	[ "$out" = "$(printf 'keyorix_linux_amd64\nkeyorix-server-airgap_linux_amd64\nkeyorix_0.97.0_linux_amd64.tar.gz')" ]; then
	ok "good checksums.txt: three names, in order"
else
	bad "good checksums.txt was refused or printed the wrong names"
fi

refuse() { # label, content
	printf '%s' "$2" >"$WORK/c.txt"
	if out=$("$HERE/checksum-names.sh" "$WORK/c.txt" 2>/dev/null); then
		bad "$1: accepted"
	elif [ -n "$out" ]; then
		bad "$1: refused but printed names: $out"
	else
		ok "$1: refused, nothing printed"
	fi
}
H=1111111111111111111111111111111111111111111111111111111111111111
if out=$("$HERE/checksum-names.sh" "$T/checksums-hostile-traversal.txt" 2>/dev/null); then
	bad "hostile fixture (../../../home/victim/.bashrc): accepted"
elif [ -n "$out" ]; then
	bad "hostile fixture: refused but printed names, so the good first line would be downloaded"
else
	ok "hostile fixture (../../../home/victim/.bashrc): refused, nothing printed"
fi
refuse "absolute path" "$H  /etc/cron.d/x
"
refuse "subdirectory" "$H  sub/file
"
refuse "dot-dot inside a name" "$H  a..b
"
refuse "leading dash" "$H  -oevil
"
refuse "leading dot" "$H  .hidden
"
refuse "short hash" "abc  file
"
refuse "empty file" ""

# --- redact-transcript.sh ---
LEAK='JBSWY3DPEHPK3PXP|ab12-cd34-ef56|gh78-ij90-kl12|mn34-op56-qr78'
# red, input side: the raw sample really holds the secrets, so "none left" below is not vacuous
if grep -Eq 'JBSWY3DPEHPK3PXP' "$T/transcript-sample.txt" && grep -Eq 'ab12-cd34-ef56' "$T/transcript-sample.txt"; then
	ok "raw sample holds the TOTP secret and a recovery code (the leak check below can fire)"
else
	bad "raw sample no longer holds the secrets: the redaction checks would pass on anything"
fi
# red, tool side: a redactor without the recovery-code rule leaves the codes behind and the leak check sees it
sed -e '/Save these recovery codes now/d' "$HERE/redact-transcript.sh" >"$WORK/redact-broken.sh"
chmod +x "$WORK/redact-broken.sh"
cp "$T/transcript-sample.txt" "$WORK/broken.txt"
"$WORK/redact-broken.sh" "$WORK/broken.txt" 2>/dev/null || true
if grep -Eq 'ab12-cd34-ef56|gh78-ij90-kl12|mn34-op56-qr78' "$WORK/broken.txt"; then
	ok "a redactor without the recovery-code rule is caught (codes left in the transcript)"
else
	bad "a redactor without the recovery-code rule was NOT caught: the leak check cannot fail"
fi
cp "$T/transcript-sample.txt" "$WORK/t.txt"
"$HERE/redact-transcript.sh" "$WORK/t.txt" 2>/dev/null
if grep -Eq "$LEAK" "$WORK/t.txt"; then
	bad "redaction left a secret in the transcript"
else
	ok "no TOTP secret, otpauth secret or recovery code left"
fi
for marker in 'secret=<redacted>' '<redacted-totp-secret>' '<redacted-recovery-code>'; do
	if grep -qF "$marker" "$WORK/t.txt"; then ok "marker present: $marker"; else bad "marker missing: $marker"; fi
done
if grep -qF '  Total Reads: 1' "$WORK/t.txt"; then ok "unrelated indented line kept"; else bad "unrelated indented line was redacted"; fi
if [ "$(wc -l <"$WORK/t.txt")" = "$(wc -l <"$T/transcript-sample.txt")" ]; then ok "line count unchanged"; else bad "line count changed"; fi
cp "$WORK/t.txt" "$WORK/t1.txt"
"$HERE/redact-transcript.sh" "$WORK/t.txt" 2>/dev/null
if diff -q "$WORK/t1.txt" "$WORK/t.txt" >/dev/null; then ok "second pass changes nothing"; else bad "second pass changed the file"; fi

# a run that died inside the recovery-code list (no [exit line) still redacts to the end of the file
printf 'Save these recovery codes now -- they will not be shown again:\n\n  zz11-yy22-xx33\n' >"$WORK/cut.txt"
"$HERE/redact-transcript.sh" "$WORK/cut.txt" 2>/dev/null
if grep -q 'zz11-yy22-xx33' "$WORK/cut.txt"; then bad "truncated transcript kept a recovery code"; else ok "truncated transcript: recovery code redacted"; fi

# --- ABA selftests of the connected half ---
for st in verify-signed-checksums-selftest.sh prepare-connected-copy-selftest.sh; do
	if "$HERE/$st" >"$WORK/$st.out" 2>&1; then ok "$st: all cases green"; else bad "$st failed"; sed 's/^/     /' "$WORK/$st.out" >&2; fi
done

if [ "$fail" = 0 ]; then echo "selftest: all checks passed"; else echo "selftest: FAILED"; exit 1; fi
