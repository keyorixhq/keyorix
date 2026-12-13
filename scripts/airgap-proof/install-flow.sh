#!/usr/bin/env bash
# install-flow.sh: drive docs/install/offline-install.sh (INSTALL-WITH-AI.md, "Without an
# assistant") end to end inside the proof namespace, doing the operator steps the script prints.
# Run it on the proof host, outside the namespace; every command it runs goes through
# ns.sh exec, so it is recorded in the transcript and cannot reach the network.
#
#   install-flow.sh --dir INSTALL_DIR --bin-dir DIR [--postgres-dsn DSN] [--http-port N]
#
# The operator steps are done the way a person would, except that a one-line TOTP generator
# (totp.py) stands in for the authenticator app, and the recovery key is generated and not kept
# (this is a throwaway instance). Env: AIRGAP_W (work dir), AIRGAP_HOME (the CLI's HOME, so the
# host user's own ~/.config/keyorix is never touched; default $AIRGAP_W/airgap-host/home).
set -euo pipefail
# SC2016: the single-quoted sh -c texts below are meant to be expanded by the inner sh from its
# positional parameters, not by this shell.
# shellcheck disable=SC2016

W=${AIRGAP_W:-$HOME/work/AIRGAP-INSTALL-PROOF-1}
HOME_DIR=${AIRGAP_HOME:-$W/airgap-host/home}
DOCS=$W/airgap-host/repo-docs
DIR='' BIN='' DSN='' PORT=8080
while [ $# -gt 0 ]; do
	case $1 in
	--dir) DIR=$2; shift 2 ;;
	--bin-dir) BIN=$2; shift 2 ;;
	--postgres-dsn) DSN=$2; shift 2 ;;
	--http-port) PORT=$2; shift 2 ;;
	*) echo "install-flow: unknown flag $1" >&2; exit 2 ;;
	esac
done
[ -n "$DIR" ] && [ -n "$BIN" ] || { echo "install-flow: --dir and --bin-dir are required" >&2; exit 2; }
NS=$W/ns.sh
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# The transcript (ns.sh exec appends every command and its output) holds the TOTP secret, the otpauth
# link and the recovery codes `mfa enroll` / `mfa activate` print. Redact it when this script ends,
# whether it finished or died, so the file that is carried off the host never has them.
trap '"$HERE/redact-transcript.sh" "$W/transcript.txt"' EXIT
x() { "$NS" exec env HOME="$HOME_DIR" "$@"; }
# inst CMD [ARG...]: run CMD inside the namespace with $DIR as the working directory. CMD is shell
# text in single quotes; DIR and the ARGs reach it as positional parameters ("$1", "$2", ...), never
# spliced into the text, so a value with a space or a quote cannot change what runs.
inst() {
	local cmd=$1
	shift
	x sh -c 'dir=$1; cmd=$2; shift 2; cd "$dir" && eval "$cmd"' sh "$DIR" "$cmd" "$@"
}

args=(--bin-dir "$BIN" --admin-email admin@example.com --dir "$DIR" --http-port "$PORT")
[ -z "$DSN" ] || args+=(--postgres-dsn "$DSN")

x sh "$DOCS/docs/install/offline-install.sh" setup "${args[@]}"
inst './bin/keyorix login --server "https://localhost:$1" --username admin < secrets/admin_password' "$PORT"
enroll=$(inst './bin/keyorix mfa enroll' | tee /dev/stderr)
secret=$(printf '%s\n' "$enroll" | sed -n 's/^  \([A-Z2-7]\{16,\}\)$/\1/p' | head -n 1)
[ -n "$secret" ] || { echo "install-flow: could not read the TOTP secret from 'mfa enroll'" >&2; exit 1; }
python3 -I "$W/tools/totp.py" "$secret" >"$HOME_DIR/code.txt"
x env KEYORIX_PASSWORD_FILE="$DIR/secrets/admin_password" sh -c 'cd "$1" && ./bin/keyorix mfa activate < "$2"' sh "$DIR" "$HOME_DIR/code.txt"
x sh "$DOCS/docs/install/offline-install.sh" finish --dir "$DIR"
# Without a terminal rotate needs a destination for the key: a sheet outside the install directory,
# deleted as soon as rotate returns.
dbenv=()
[ -z "$DSN" ] || dbenv=(KEYORIX_DB_PASSWORD_FILE=secrets/db_password)
x env KEYORIX_MASTER_PASSWORD_FILE=secrets/master_password ${dbenv[@]+"${dbenv[@]}"} sh -c 'cd "$1" && rm -f "$2" && ./bin/keyorix-server admin recovery-key rotate --config ./keyorix.yaml --recovery-key-file "$2" >/dev/null && rm -f "$2" && echo "recovery key generated, not kept: throwaway instance"' sh "$DIR" "$HOME_DIR/recovery-sheet.txt"
x env KEYORIX_RECOVERY_KEY_DONE=1 sh "$DOCS/docs/install/offline-install.sh" finish --dir "$DIR"
