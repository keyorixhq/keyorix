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
x() { "$NS" exec env HOME="$HOME_DIR" "$@"; }
inst() { x sh -c "cd $DIR && $*"; }

args=(--bin-dir "$BIN" --admin-email admin@example.com --dir "$DIR" --http-port "$PORT")
[ -z "$DSN" ] || args+=(--postgres-dsn "$DSN")

x sh "$DOCS/docs/install/offline-install.sh" setup "${args[@]}"
inst "./bin/keyorix login --server https://localhost:$PORT --username admin < secrets/admin_password"
enroll=$("$NS" exec env HOME="$HOME_DIR" sh -c "cd $DIR && ./bin/keyorix mfa enroll" | tee /dev/stderr)
secret=$(printf '%s\n' "$enroll" | sed -n 's/^  \([A-Z2-7]\{16,\}\)$/\1/p' | head -n 1)
[ -n "$secret" ] || { echo "install-flow: could not read the TOTP secret from 'mfa enroll'" >&2; exit 1; }
python3 -I "$W/tools/totp.py" "$secret" >"$HOME_DIR/code.txt"
x env KEYORIX_PASSWORD_FILE="$DIR/secrets/admin_password" sh -c "cd $DIR && ./bin/keyorix mfa activate < $HOME_DIR/code.txt"
x sh "$DOCS/docs/install/offline-install.sh" finish --dir "$DIR"
dbpw=; [ -z "$DSN" ] || dbpw=KEYORIX_DB_PASSWORD_FILE=secrets/db_password
x env KEYORIX_MASTER_PASSWORD_FILE=secrets/master_password $dbpw sh -c "cd $DIR && ./bin/keyorix-server admin recovery-key rotate --config ./keyorix.yaml >/dev/null && echo 'recovery key generated, not kept: throwaway instance'"
x env KEYORIX_RECOVERY_KEY_DONE=1 sh "$DOCS/docs/install/offline-install.sh" finish --dir "$DIR"
