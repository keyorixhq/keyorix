#!/bin/zsh
# Writes a `go test -overlay` file that routes the three places storage opens a
# database through internal/fuzzutil/sqltenant, without editing any production file.
# Patched copies go to the output directory; the overlay maps the real paths to them.
#
#   internal/fuzzutil/sqltenant/overlay.sh [outdir]      # prints the overlay.json path
#   KEYORIX_SQLTENANT_ORACLE=report go test -overlay=<that path> ./internal/storage/
#
# A pattern that no longer matches is an error, never a silent no-op: an oracle that
# is not hooked would otherwise look like a clean run (the run also prints NOT HOOKED).
set -eu

[ -r "$HOME/proj/prompts/bin/lib-log.sh" ] && . "$HOME/proj/prompts/bin/lib-log.sh"
(( $+functions[klog_act] )) || klog_act() { :; }

root=$(git rev-parse --show-toplevel)
# Outside the repo tree: source-scanning guard tests (the SQLite open-path guard) walk it
# and would flag the patched copies.
out=${1:-${TMPDIR:-/tmp}/sqltenant-overlay}
mkdir -p "$out"
imp='"github.com/keyorixhq/keyorix/internal/fuzzutil/sqltenant"'

typeset -a entries
patch() { # file, sed expression, text that must appear after patching
  local src="$root/$1" dst="$out/${1//\//__}"
  sed -E -e "$2" "$src" | awk -v imp="$imp" '{print} /^import \(/ && !d {print "\t" imp; d=1}' > "$dst"
  if ! grep -qF -- "$3" "$dst"; then
    echo "overlay.sh: pattern for $1 no longer matches; update the hook" >&2
    exit 1
  fi
  entries+=("\"$src\": \"$dst\"")
}

patch internal/storage/sqlite_write_gate.go \
  's/sql\.Open\(sqlite\.DriverName, dsn\)/sql.Open(sqltenant.DriverName(sqlite.DriverName), dsn)/' \
  'sqltenant.DriverName(sqlite.DriverName)'
patch internal/storage/sqlitedialect/sqlite.go \
  's/sql\.Open\(dialector\.DriverName, dialector\.DSN\)/sql.Open(sqltenant.DriverName(dialector.DriverName), dialector.DSN)/' \
  'sqltenant.DriverName(dialector.DriverName)'
patch internal/storage/postgres_capacity_error.go \
  's/capacityConnector\{stdlib\.GetConnector\(cc, opts\.\.\.\)\}/capacityConnector{sqltenant.WrapConnector(stdlib.GetConnector(cc, opts...))}/' \
  'sqltenant.WrapConnector(stdlib.GetConnector'

printf '{"Replace": {%s}}\n' "${(j:, :)entries}" > "$out/overlay.json"
klog_act "wrote sqltenant overlay" "$out/overlay.json" || true
echo "$out/overlay.json"
