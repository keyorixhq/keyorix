#!/usr/bin/env bash
# checksum-names.sh: print the file names a checksums.txt lists, one per line, after checking
# that every one is safe to use as a path under a download directory and as a URL suffix.
#
#   checksum-names.sh CHECKSUMS_FILE
#
# prepare-connected.sh calls it only AFTER `cosign verify-blob` accepted checksums.txt, so a
# swapped file cannot steer a download. The check stays as a second line: a signed file is
# still data. Every line must be `<64 hex>  <name>` (or `<64 hex> *<name>`); a name must be
# [A-Za-z0-9_][A-Za-z0-9._+-]* and contain no `/` and no `..`. One bad line fails the whole file
# and nothing is printed, so a caller never downloads a partial list.
set -euo pipefail

say() { printf '%s checksum-names: %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

[ $# -eq 1 ] && [ -f "$1" ] || { echo "usage: checksum-names.sh CHECKSUMS_FILE" >&2; exit 2; }

names=()
n=0
while IFS= read -r line || [ -n "$line" ]; do
	n=$((n + 1))
	[ -n "$line" ] || continue
	if [[ $line =~ ^[0-9a-f]{64}\ [\ \*]([^[:space:]]+)$ ]]; then
		name=${BASH_REMATCH[1]}
	else
		say "REFUSED: $1 line $n is not '<sha256>  <name>'"
		exit 1
	fi
	case $name in
	*/* | *..*)
		say "REFUSED: $1 line $n: name contains '/' or '..' (path traversal)"
		exit 1
		;;
	esac
	if ! [[ $name =~ ^[A-Za-z0-9_][A-Za-z0-9._+-]*$ ]]; then
		say "REFUSED: $1 line $n: name has a character outside [A-Za-z0-9._+-] or starts with '.' or '-'"
		exit 1
	fi
	names+=("$name")
done <"$1"

[ "${#names[@]}" -gt 0 ] || { say "REFUSED: $1 lists no files"; exit 1; }
say "accepted ${#names[@]} file names from $1"
printf '%s\n' "${names[@]}"
