#!/usr/bin/env bash
# apply-plant.sh -- oh_apply_plant, sourced by oracle-health.sh and tests/oracle_health.bats.
#
# oh_apply_plant <tree> <patch>: apply a planted-defect patch inside <tree> and prove it
# changed every file it names. Prints the reason on stdout and returns 1 when the patch
# does not apply, names no file, or changed fewer files than it names.
#
# Why the count: when <tree> is a plain export (no .git of its own) that sits inside another
# repository (a --workdir under a checkout), `git apply` discovers that outer repository and
# can skip paths without failing, so the plant runs unmodified and reads MISSED, which looks
# like a blind oracle (seen on cli-apierror-message-dropped: control PASS, "planted defect
# applied", planted PASS). GIT_CEILING_DIRECTORIES stops the discovery, and the count of
# "Applied patch ... cleanly" lines against the patch's own file list fails loudly if a
# skip still happens.
oh_apply_plant() {
	local tree=$1 patch=$2 want out got
	want=$(git apply --numstat "$patch" 2>/dev/null | wc -l | tr -d ' ')
	if [ "${want:-0}" -eq 0 ]; then
		echo "patch $(basename "$patch") names no file to change"
		return 1
	fi
	if ! out=$(cd "$tree" && GIT_CEILING_DIRECTORIES=$(dirname "$tree") git apply --verbose --whitespace=nowarn "$patch" 2>&1); then
		printf '%s\n' "$out"
		return 1
	fi
	got=$(printf '%s\n' "$out" | grep -c '^Applied patch .* cleanly')
	if [ "$got" -ne "$want" ]; then
		echo "patch $(basename "$patch") changed $got of $want files (git apply skipped paths outside $tree)"
		return 1
	fi
	return 0
}
