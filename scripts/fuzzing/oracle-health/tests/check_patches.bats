#!/usr/bin/env bats
# Tests for check-patches.sh (the daily "does every planted-defect patch still apply"
# check) over a throwaway repository with its own entries.d. No go, no network.
# Run: bats scripts/fuzzing/oracle-health/tests/check_patches.bats

setup() {
	HERE="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"
	T="$BATS_TEST_TMPDIR"
	make_repo
}

make_repo() {
	R="$T/repo"
	E="$R/scripts/fuzzing/oracle-health/entries.d"
	mkdir -p "$E"
	cp "$HERE/check-patches.sh" "$HERE/lib.sh" "$R/scripts/fuzzing/oracle-health/"
	printf 'package a\n\nvar Guard = true\n' >"$R/a.go"
	git -C "$R" init -q
	git -C "$R" add -A
	git -C "$R" -c user.email=t@t -c user.name=t commit -q -m base
}

# add_entry <id> [extra conf lines...]: a plant entry whose patch applies to a.go.
add_entry() {
	local id=$1
	shift
	printf 'PKG=./.\nRUN=^FuzzX$\nMARKERS=ORACLE FIRED\n' >"$E/$id.conf"
	[ $# -eq 0 ] || printf '%s\n' "$@" >>"$E/$id.conf"
	good_patch >"$E/$id.patch"
}

good_patch() {
	printf -- '--- a/a.go\n+++ b/a.go\n@@ -1,3 +1,3 @@\n package a\n \n-var Guard = true\n+var Guard = false\n'
}

stale_patch() {
	printf -- '--- a/a.go\n+++ b/a.go\n@@ -1,3 +1,3 @@\n package a\n \n-var Guard = nothere\n+var Guard = false\n'
}

check() {
	run bash "$R/scripts/fuzzing/oracle-health/check-patches.sh" "$@"
}

@test "check-patches: a patch that applies exits 0" {
	add_entry e1
	check
	[ "$status" -eq 0 ]
	[[ "$output" == *"1 plant entries, 0 stale"* ]]
}

@test "check-patches: a patch that does not apply exits 1 and names the entry" {
	add_entry e1
	add_entry e2
	stale_patch >"$E/e2.patch"
	check
	[ "$status" -eq 1 ]
	[[ "$output" == *"STALE  e2:"* ]]
	[[ "$output" != *"STALE  e1:"* ]]
	[[ "$output" == *"2 plant entries, 1 stale"* ]]
}

@test "check-patches: a missing patch file exits 1" {
	add_entry e1
	rm "$E/e1.patch"
	check
	[ "$status" -eq 1 ]
	[[ "$output" == *"STALE  e1: patch file e1.patch is missing"* ]]
}

@test "check-patches: a bad KIND is reported as a bad conf, not skipped" {
	add_entry e1
	add_entry e2 KIND=plnat
	check
	[ "$status" -eq 1 ]
	[[ "$output" == *"STALE  e2: bad conf:"*"KIND must be plant or selftest"* ]]
	[[ "$output" == *"2 plant entries, 1 stale"* ]]
}

@test "check-patches: a conf the runner refuses (unknown key) is reported" {
	add_entry e1 TYPO=1
	check
	[ "$status" -eq 1 ]
	[[ "$output" == *"STALE  e1: bad conf:"*"unknown key TYPO"* ]]
}

@test "check-patches: an empty registry is an error, not a pass" {
	check
	[ "$status" -eq 2 ]
	[[ "$output" == *"no plant entries"* ]]
}

@test "check-patches: a registry of only selftest entries is an error" {
	printf 'KIND=selftest\nCMD=true\nMARKERS=m\n' >"$E/s1.conf"
	check
	[ "$status" -eq 2 ]
}

@test "check-patches: a repeated PATCH key uses the last one, like the runner" {
	# first value is the good file, last value (which wins) is the stale one
	add_entry e1 PATCH=e1.patch PATCH=bad.patch
	stale_patch >"$E/bad.patch"
	check
	[ "$status" -eq 1 ]
	[[ "$output" == *"STALE  e1:"* ]]
}

@test "check-patches: a selftest entry is skipped and not counted" {
	add_entry e1
	printf 'KIND=selftest\nCMD=true\nMARKERS=m\n' >"$E/s1.conf"
	check
	[ "$status" -eq 0 ]
	[[ "$output" == *"1 plant entries, 0 stale"* ]]
}

@test "check-patches: a missing registry directory is a usage error" {
	check --entries "$T/nope"
	[ "$status" -eq 2 ]
}

# drift_patch: the plant's removed line is still in a.go but its context line is not.
drift_patch() {
	printf -- '--- a/a.go\n+++ b/a.go\n@@ -1,3 +1,3 @@\n package a\n \n-var Guard = true\n+var Guard = false\n' | sed 's/^ package a$/ package moved/'
}

@test "check-patches: a stale entry names the file, the first conflicting hunk and the owning target" {
	add_entry e1 TARGET=FuzzGuard
	stale_patch >"$E/e1.patch"
	check
	[ "$status" -eq 1 ]
	[[ "$output" == *"STALE  e1: error: patch failed: a.go:1"* ]]
	[[ "$output" == *"file:   a.go"* ]]
	[[ "$output" == *"hunk:   @@ -1,3 +1,3 @@"* ]]
	[[ "$output" == *"plant:  -var Guard = nothere"* ]]
	[[ "$output" == *"target: FuzzGuard in ./."* ]]
}

@test "check-patches: a plant whose line is gone says the code changed shape" {
	add_entry e1
	stale_patch >"$E/e1.patch"
	check
	[[ "$output" == *"that line is gone from the file: the code changed shape"* ]]
}

@test "check-patches: a plant whose line is still there says the context drifted" {
	add_entry e1
	drift_patch >"$E/e1.patch"
	check
	[ "$status" -eq 1 ]
	[[ "$output" == *"plant:  -var Guard = true"* ]]
	[[ "$output" == *"still in the file at line 3: context drifted"* ]]
}

@test "check-patches: with no TARGET key the target line falls back to RUN" {
	add_entry e1
	stale_patch >"$E/e1.patch"
	check
	[[ "$output" == *"target: ^FuzzX\$ in ./."* ]]
}

@test "check-patches: the explanation is attached to the failing hunk, not the first one" {
	add_entry e1
	printf 'l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\nl11\nl12\n' >"$R/a.go"
	git -C "$R" add -A
	git -C "$R" -c user.email=t@t -c user.name=t commit -q -m two-hunks
	printf -- '--- a/a.go\n+++ b/a.go\n@@ -1,3 +1,3 @@\n l1\n-l2\n+L2\n l3\n@@ -9,3 +9,3 @@\n l9\n-nothere\n+L11\n l11\n' >"$E/e1.patch"
	check
	[ "$status" -eq 1 ]
	[[ "$output" == *"patch failed: a.go:9"* ]]
	[[ "$output" == *"hunk:   @@ -9,3 +9,3 @@"* ]]
	[[ "$output" == *"plant:  -nothere"* ]]
}

@test "check-patches: a drifted plant reports the line the patch expects and the line drift" {
	add_entry e1
	# the plant's line moves from line 3 (what the patch expects) to line 8
	printf 'package a\n\nx1\nx2\nx3\nx4\nx5\nvar Guard = true\n' >"$R/a.go"
	git -C "$R" add -A
	git -C "$R" -c user.email=t@t -c user.name=t commit -q -m moved
	check
	[ "$status" -eq 1 ]
	[[ "$output" == *"still in the file at line 8: context drifted"* ]]
	[[ "$output" == *"patch expects line 3, drift +5"* ]]
}

@test "check-patches: a stale run ends with the one-line regenerate hint, a clean run does not" {
	add_entry e1
	check
	[ "$status" -eq 0 ]
	[[ "$output" != *"regenerate a stale plant"* ]]
	stale_patch >"$E/e1.patch"
	check
	[ "$status" -eq 1 ]
	[[ "$output" == *"check-patches: regenerate a stale plant by hand: "*"git diff FILE > entries.d/ID.patch"* ]]
	# the hint is the last line, so it is the one that is read
	[[ "${lines[${#lines[@]}-1]}" == "check-patches: regenerate a stale plant"* ]]
}

@test "check-patches: a stale entry names the commit that last touched the file" {
	add_entry e1 TARGET=FuzzGuard
	printf 'package a\n\nvar Guard = true\nvar Other = 1\n' >"$R/a.go"
	git -C "$R" -c user.email=t@t -c user.name=t commit -q -am "fix(a): unrelated change (#1234)"
	stale_patch >"$E/e1.patch"
	check
	[ "$status" -eq 1 ]
	[[ "$output" == *"last touched by: "*" fix(a): unrelated change (#1234)"* ]]
}

@test "check-patches: a patch that applies prints no last-touched line" {
	add_entry e1
	check
	[ "$status" -eq 0 ]
	[[ "$output" != *"last touched by"* ]]
}
