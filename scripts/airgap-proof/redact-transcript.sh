#!/usr/bin/env bash
# redact-transcript.sh: remove the TOTP secret, the otpauth `secret=` value and the MFA recovery
# codes from a proof transcript, in place, before it leaves the host. install-flow.sh runs it on
# exit (also after a failed run), so the transcript is never carried unredacted.
#
#   redact-transcript.sh TRANSCRIPT_FILE
#
# What `keyorix mfa enroll` and `mfa activate` print is matched by shape:
#   - any `secret=VALUE` (the otpauth:// link)                        -> secret=<redacted>
#   - a line of two spaces and 16+ base32 characters (manual-entry)   -> <redacted-totp-secret>
#   - every two-space-indented line from "Save these recovery codes now" to the next "[exit N]"
#     line (the range is open-ended on purpose: a run that died mid-list redacts to the end)
# It then re-reads the result and fails if a secret= value or a base32 line is still there.
# Running it twice changes nothing.
set -euo pipefail

say() { printf '%s redact-transcript: %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

[ $# -eq 1 ] || { echo "usage: redact-transcript.sh TRANSCRIPT_FILE" >&2; exit 2; }
f=$1
if [ ! -f "$f" ]; then
	say "skip: $f does not exist, nothing to redact"
	exit 0
fi

tmp=$f.redacting
sed -E \
	-e 's/(secret=)[^&[:space:]]+/\1<redacted>/g' \
	-e 's/^  [A-Z2-7]{16,}$/  <redacted-totp-secret>/' \
	-e '/^Save these recovery codes now/,/^\[exit /s/^  [^[:space:]].*$/  <redacted-recovery-code>/' \
	"$f" >"$tmp"

if grep -Eq 'secret=[^<]|^  [A-Z2-7]{16,}$' "$tmp"; then
	rm -f "$tmp"
	say "FAILED: a secret is still present in $f after the pass; transcript left as is, do not carry it"
	exit 1
fi
if [ "$(wc -l <"$tmp")" -ne "$(wc -l <"$f")" ]; then
	rm -f "$tmp"
	say "FAILED: line count changed, redaction aborted for $f"
	exit 1
fi
chmod --reference="$f" "$tmp" 2>/dev/null || true
mv "$tmp" "$f"
say "redacted $f: $(grep -c '<redacted' "$f" || true) redaction marker lines"
