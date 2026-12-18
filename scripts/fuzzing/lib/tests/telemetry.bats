#!/usr/bin/env bats
# Tests for scripts/fuzzing/lib/telemetry.sh, the bash writer of run telemetry schema 1.
# Run: bats scripts/fuzzing/lib/tests
#
# The golden files under testdata/ are copies of corobix-private
# engine/telemetry/testdata (commit 9d5b37599d62 of main, 2026-12-18); the Go writer
# is tested against the same bytes. sha256:
#   d94bef955ae7ca643522ffd1196b6141ca0aa36f5cac0c7638137851f4d5d56d  vector.tsv
#   ecfed3e5e12e8016614387018a65566b02d23ab0547081be78b636553ea114f6  golden/events.jsonl
#   3a8f04a545662f4c2de33e88651f1fdd2c137297c0e93b7e8690a2f5c81a6f81  golden/results.jsonl
# Every test that uses bash runs under /bin/bash (3.2 on macOS) and under the bash on PATH.

setup() {
	HERE="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"
	DATA="$BATS_TEST_DIRNAME/testdata"
	T="$BATS_TEST_TMPDIR"
	SHELLS=()
	local s seen=" "
	for s in /bin/bash "$(command -v bash)"; do
		[ -x "$s" ] || continue
		case $seen in *" $s "*) continue ;; esac
		seen="$seen$s "
		SHELLS+=("$s")
	done
}

# json_ok FILE...: every line (or the whole file for .json) parses; skipped, and said so, without python3.
json_ok() {
	if ! command -v python3 >/dev/null 2>&1; then
		echo "skip: python3 not found, JSON validity not checked" >&2
		return 0
	fi
	python3 -I - "$@" <<'PY'
import json, sys
for p in sys.argv[1:]:
    text = open(p, encoding="utf-8").read()
    if p.endswith(".json"):
        json.loads(text)
    else:
        for n, line in enumerate(text.splitlines(), 1):
            json.loads(line)
PY
}

# ---- golden vector -----------------------------------------------------------

@test "golden: events.jsonl and results.jsonl equal the Go writer's bytes, every shell" {
	local sh n=0
	for sh in "${SHELLS[@]}"; do
		n=$((n + 1))
		run "$sh" "$BATS_TEST_DIRNAME/drive-vector.sh" "$T/run$n" "$DATA/vector.tsv" fixed-clock
		[ "$status" -eq 0 ] || { echo "$sh: $output"; return 1; }
		cmp "$DATA/golden/events.jsonl" "$T/run$n/events.jsonl"
		cmp "$DATA/golden/results.jsonl" "$T/run$n/results.jsonl"
		json_ok "$T/run$n/events.jsonl" "$T/run$n/results.jsonl" "$T/run$n/manifest.json"
	done
}

@test "golden: with the real clock the files equal the golden ones once every ts is normalised" {
	local sh n=0
	for sh in "${SHELLS[@]}"; do
		n=$((n + 1))
		run "$sh" "$BATS_TEST_DIRNAME/drive-vector.sh" "$T/real$n" "$DATA/vector.tsv"
		[ "$status" -eq 0 ] || { echo "$sh: $output"; return 1; }
		sed -E 's/"ts":"[^"]*"/"ts":"T"/' "$T/real$n/events.jsonl" >"$T/real$n.events"
		sed -E 's/"ts":"[^"]*"/"ts":"T"/' "$DATA/golden/events.jsonl" >"$T/golden.events"
		cmp "$T/golden.events" "$T/real$n.events"
		cmp "$DATA/golden/results.jsonl" "$T/real$n/results.jsonl"
		# the real stamps have the schema's shape
		run grep -cEv '^\{"ts":"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z",' "$T/real$n/events.jsonl"
		[ "$output" = 0 ]
	done
}

@test "manifest: schema 1, start and end, exit code, no host name, command cut down" {
	local sh
	for sh in "${SHELLS[@]}"; do
		rm -rf "$T/m"
		run "$sh" "$BATS_TEST_DIRNAME/drive-vector.sh" "$T/m" "$DATA/vector.tsv" fixed-clock
		[ "$status" -eq 0 ]
		m="$T/m/manifest.json"
		grep -q '"schema": 1,' "$m"
		grep -Eq '"start": "[0-9T:.Z-]+",' "$m"
		grep -Eq '"end": "[0-9T:.Z-]+",' "$m"
		grep -q '"exit_code": 0,' "$m"
		grep -Eq '"cores": [1-9][0-9]*,' "$m"
		grep -q '"command": \["drive-vector.sh", "--vector", "<dropped>"\],' "$m"
		! grep -q "$(hostname)" "$m"
		[ ! -e "$T/m/manifest.json.tmp" ]
	done
}

# ---- JSON escaping -------------------------------------------------------------

@test "tm_esc: quotes, backslashes, newlines, tabs, controls and unicode are valid JSON" {
	local sh
	for sh in "${SHELLS[@]}"; do
		run "$sh" -c '. "$1"; tm_esc "$2"' _ "$HERE/telemetry.sh" 'a"b\c'
		[ "$output" = 'a\"b\\c' ]
		run "$sh" -c '. "$1"; tm_esc "$2"' _ "$HERE/telemetry.sh" $'l1\nl2\ttab\rcr'
		[ "$output" = 'l1\nl2\ttab\rcr' ]
		run "$sh" -c '. "$1"; tm_esc "$2"' _ "$HERE/telemetry.sh" $'bell\001end\037x'
		[ "$output" = 'bell\u0001end\u001fx' ]
		run "$sh" -c '. "$1"; tm_esc "$2"' _ "$HERE/telemetry.sh" $'h\xc3\xa9llo \xe2\x9c\x93 \xe6\x97\xa5\xe6\x9c\xac'
		[ "$output" = $'h\xc3\xa9llo \xe2\x9c\x93 \xe6\x97\xa5\xe6\x9c\xac' ]
		run "$sh" -c '. "$1"; tm_esc "$2"' _ "$HERE/telemetry.sh" $'ls\xe2\x80\xa8ps\xe2\x80\xa9'
		[ "$output" = 'ls ps ' ]
		run "$sh" -c '. "$1"; tm_esc "$2"' _ "$HERE/telemetry.sh" $'bad\xff\xfebytes'
		[ "$output" = 'bad��bytes' ]
		run "$sh" -c '. "$1"; tm_esc "$2"' _ "$HERE/telemetry.sh" '<a&b>'
		[ "$output" = '<a&b>' ]
	done
}

@test "tm_esc: a nasty string makes a JSON document that reads back to the same string" {
	command -v python3 >/dev/null 2>&1 || skip "python3 not found"
	local sh nasty
	nasty=$'q"uote \\ back\nnl\ttab\rcr \001 \xc3\xa9 \xe2\x9c\x93 \xe2\x80\xa8 {"x":1}'
	for sh in "${SHELLS[@]}"; do
		run "$sh" -c '. "$1"; printf "{\"v\":\"%s\"}" "$(tm_esc "$2")"' _ "$HERE/telemetry.sh" "$nasty"
		printf '%s' "$output" >"$T/nasty.json"
		run python3 -I -c 'import json,sys; sys.stdout.write(json.load(open(sys.argv[1], encoding="utf-8"))["v"])' "$T/nasty.json"
		[ "$output" = "$nasty" ]
	done
}

@test "manifest command with quotes and secrets stays valid JSON and drops them" {
	local sh
	for sh in "${SHELLS[@]}"; do
		rm -rf "$T/q"
		run "$sh" -c 'export RUN_TELEMETRY_DIR="$2"; . "$1"; tm_start "$2" "/x/pro\"g" --token=SECRETVALUE -p hunter2 "a b" -- --ok; tm_end 3' _ "$HERE/telemetry.sh" "$T/q"
		[ "$status" -eq 0 ]
		json_ok "$T/q/manifest.json"
		! grep -q SECRETVALUE "$T/q/manifest.json"
		! grep -q hunter2 "$T/q/manifest.json"
		grep -q '"command": \["<dropped>", "--token=<dropped>", "-p", "<dropped>", "<dropped>", "--", "--ok"\],' "$T/q/manifest.json"
		grep -q '"exit_code": 3,' "$T/q/manifest.json"
	done
}

# ---- disabled mode ---------------------------------------------------------------

@test "disabled: RUN_TELEMETRY_DIR unset writes nothing, prints nothing, returns 0" {
	local sh
	for sh in "${SHELLS[@]}"; do
		mkdir -p "$T/cwd"
		run env -u RUN_TELEMETRY_DIR "$sh" -c 'cd "$2"; . "$1"; tm_start "$2/never" a b; echo "rc=$?"; tm_event start p id k=v; echo "rc=$?"; tm_event BOGUS; echo "rc=$?"; tm_result id NOT-A-WORD wall_s=x; echo "rc=$?"; tm_end 1; echo "rc=$?"' _ "$HERE/telemetry.sh" "$T/cwd"
		[ "$status" -eq 0 ]
		[ "$output" = $'rc=0\nrc=0\nrc=0\nrc=0\nrc=0' ]
		[ -z "$(ls -A "$T/cwd")" ]
		[ ! -e "$T/never" ]
		# an empty value is unset too
		run env RUN_TELEMETRY_DIR= "$sh" -c 'cd "$2"; . "$1"; tm_start; tm_event start p id; tm_result i ok; tm_end' _ "$HERE/telemetry.sh" "$T/cwd"
		[ "$status" -eq 0 ]
		[ -z "$output" ]
		[ -z "$(ls -A "$T/cwd")" ]
	done
}

@test "disabled: sourcing the library prints nothing and leaves the shell options alone" {
	local sh
	for sh in "${SHELLS[@]}"; do
		run env -u RUN_TELEMETRY_DIR "$sh" -c 'o1=$-; . "$1"; [ "$o1" = "$-" ] && echo same' _ "$HERE/telemetry.sh"
		[ "$output" = same ]
	done
}

@test "enabled but tm_start not called: events and results are silent no-ops" {
	local sh
	for sh in "${SHELLS[@]}"; do
		run env RUN_TELEMETRY_DIR="$T/nostart" "$sh" -c '. "$1"; tm_event start p id; tm_result i ok; tm_end' _ "$HERE/telemetry.sh"
		[ "$status" -eq 0 ]
		[ -z "$output" ]
		[ ! -e "$T/nostart" ]
	done
}

# ---- outcome words ---------------------------------------------------------------------

@test "outcome: oracle-health words map as engine/outcome says; unified words stay" {
	. "$HERE/telemetry.sh"
	[ "$(_tm_outcome DETECTED)" = killed-by-seeds ]
	[ "$(_tm_outcome MISSED)" = survived ]
	[ "$(_tm_outcome KNOWN-BLIND)" = known-blind ]
	[ "$(_tm_outcome BLIND-FIXED)" = killed-by-seeds ]
	[ "$(_tm_outcome WRONG-MARKER)" = wrong-marker ]
	[ "$(_tm_outcome CONTROL-RED)" = control-failed ]
	[ "$(_tm_outcome PLANT-STALE)" = harness-error ]
	[ "$(_tm_outcome PLANT-BROKEN)" = harness-error ]
	[ "$(_tm_outcome SKIP)" = skip ]
	local w
	for w in killed-by-seeds killed-by-fuzz survived harness-error control-failed wrong-marker skip known-blind ok failed killed not-built inconclusive control-ok control-FAIL:survived; do
		[ "$(_tm_outcome "$w")" = "$w" ]
	done
}

@test "outcome: an unknown word is an error, writes nothing and is not echoed" {
	local sh
	for sh in "${SHELLS[@]}"; do
		rm -rf "$T/u"
		run env RUN_TELEMETRY_DIR="$T/u" "$sh" -c '. "$1"; tm_start "$2"; tm_result id SECRETWORD kind=plant-defect; echo "rc=$?"; tm_result id detected; echo "rc=$?"; tm_result id CONTROL-FAIL; echo "rc=$?"; tm_result id CONF-ERROR; echo "rc=$?"' _ "$HERE/telemetry.sh" "$T/u"
		[[ $output == *rc=2*rc=2*rc=2*rc=2* ]]
		[[ $output != *SECRETWORD* ]]
		[ ! -e "$T/u/results.jsonl" ]
	done
}

# ---- limits of the text -----------------------------------------------------------------

@test "limits: refused events and results are not written and the refusal does not repeat them" {
	local sh
	refused() { # refused SHELL FUNCTION ARG...: must fail, write nothing, not echo SENTINEL
		local sh=$1
		shift
		run env RUN_TELEMETRY_DIR="$T/l" "$sh" -c '. "$1"; _TM_DIR="$2"; shift 2; "$@"' _ "$HERE/telemetry.sh" "$T/l" "$@"
		[ "$status" -ne 0 ]
		[[ $output != *SENTINEL* ]]
		[ ! -e "$T/l/events.jsonl" ]
		[ ! -e "$T/l/results.jsonl" ]
	}
	for sh in "${SHELLS[@]}"; do
		rm -rf "$T/l"
		mkdir -p "$T/l"
		refused "$sh" tm_event start p $'SENTINEL\nx'
		refused "$sh" tm_event start p 'SENTINEL"q'
		refused "$sh" tm_event SENTINEL p id
		refused "$sh" tm_event start 'bad SENTINEL phase' id
		refused "$sh" tm_event note p id 'k=SENTINEL with space'
		refused "$sh" tm_event note p id "k=SENTINEL$(printf '%065d' 0)"
		refused "$sh" tm_event note p id SENTINELnokv
		refused "$sh" tm_event note p id a=1 b=2 c=3 d=4 e=5 f=6 g=7 SENTINEL=8 i=9
		refused "$sh" tm_result i ok wall_s=-1
		refused "$sh" tm_result i ok wall_s=NaN
		refused "$sh" tm_result i ok execs=-3
		refused "$sh" tm_result i ok SENTINEL=1
		refused "$sh" tm_result 'i SENTINEL d' ok
		refused "$sh" tm_result i ok kind=SENTINEL/kind
	done
}

@test "limits: a field named like a secret is written as <dropped>; a repeated key keeps the last value; keys are sorted" {
	local sh
	for sh in "${SHELLS[@]}"; do
		rm -rf "$T/f"
		run env RUN_TELEMETRY_DIR="$T/f" "$sh" -c '. "$1"; tm_start "$2"; tm_event note p id Zed=1 API_KEY=abc k=1 passWORD=x auth=y k=2 a_b=3 a=4' _ "$HERE/telemetry.sh" "$T/f"
		[ "$status" -eq 0 ]
		grep -q '"fields":{"API_KEY":"<dropped>","Zed":"1","a":"4","a_b":"3","auth":"<dropped>","k":"2","passWORD":"<dropped>"}}$' "$T/f/events.jsonl"
		! grep -q abc "$T/f/events.jsonl"
	done
}

@test "wall_s is kept to two decimals, shortest form; counts lose leading zeros" {
	local sh
	for sh in "${SHELLS[@]}"; do
		rm -rf "$T/w"
		run env RUN_TELEMETRY_DIR="$T/w" "$sh" -c '. "$1"; tm_start "$2"; tm_result a ok wall_s=90.25; tm_result b ok wall_s=5; tm_result c ok wall_s=0.5; tm_result d ok wall_s=1.234; tm_result e ok wall_s=1.235; tm_result f ok wall_s=2.50 execs=007; tm_result g ok wall_s=3.00; tm_result h ok; tm_result i ok wall_s=0.004; tm_result j ok wall_s=0.005' _ "$HERE/telemetry.sh" "$T/w"
		[ "$status" -eq 0 ]
		run grep -o '"wall_s":[^,}]*' "$T/w/results.jsonl"
		[ "$output" = $'"wall_s":90.25\n"wall_s":5\n"wall_s":0.5\n"wall_s":1.23\n"wall_s":1.24\n"wall_s":2.5\n"wall_s":3\n"wall_s":0\n"wall_s":0\n"wall_s":0.01' ]
		grep -q '"execs":7' "$T/w/results.jsonl"
	done
}

@test "host: on Linux a start and an end sample are written, valid JSON; elsewhere none and the manifest says so" {
	local sh
	for sh in "${SHELLS[@]}"; do
		rm -rf "$T/h"
		run env RUN_TELEMETRY_DIR="$T/h" "$sh" -c '. "$1"; tm_start "$2"; tm_end 0' _ "$HERE/telemetry.sh" "$T/h"
		[ "$status" -eq 0 ]
		if [ -r /proc/loadavg ]; then
			[ "$(wc -l <"$T/h/host.jsonl")" -eq 2 ]
			json_ok "$T/h/host.jsonl"
			grep -q '"load1":' "$T/h/host.jsonl"
			[ "$(grep -c '"cpu_busy"' "$T/h/host.jsonl")" -le 1 ]
		else
			[ ! -e "$T/h/host.jsonl" ]
			grep -q '"host": false' "$T/h/manifest.json"
		fi
	done
}

@test "an unwritable directory is reported once, returns non-zero and later calls stay silent" {
	local sh
	for sh in "${SHELLS[@]}"; do
		run env RUN_TELEMETRY_DIR="$T/nofile/sub" "$sh" -c ': >"$2"; . "$1"; tm_start "$2/sub"; echo "rc=$?"; tm_event start p id; echo "rc=$?"; tm_end; echo "rc=$?"' _ "$HERE/telemetry.sh" "$T/nofile"
		[ "$status" -eq 0 ]
		[ "$output" = $'telemetry: cannot create the telemetry directory\nrc=1\nrc=0\nrc=0' ]
	done
}

@test "host: a Linux-shaped /proc gives load, memory, swap, pressure and, at the end, cpu_busy" {
	local sh p="$T/proc"
	for sh in "${SHELLS[@]}"; do
		rm -rf "$p" "$T/lx"
		mkdir -p "$p/pressure"
		echo "0.52 1.00 0.10 1/200 999" >"$p/loadavg"
		printf 'MemTotal:       16000000 kB\nMemFree:  100 kB\nMemAvailable:    8000000 kB\nSwapTotal:   2000 kB\nSwapFree:    500 kB\n' >"$p/meminfo"
		echo "cpu  100 0 100 800 0 0 0 0 0 0" >"$p/stat"
		echo "some avg10=0.50 avg60=0.10 avg300=0.00 total=1" >"$p/pressure/cpu"
		printf 'some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=9.00 avg60=0 avg300=0 total=0\n' >"$p/pressure/memory"
		echo "some avg10=12.25 avg60=0.10 avg300=0.00 total=1" >"$p/pressure/io"
		run env _TM_PROC="$p" RUN_TELEMETRY_DIR="$T/lx" "$sh" -c '. "$1"; tm_start "$2"; echo "cpu  200 0 200 1000 0 0 0 0 0 0" >"$3/stat"; tm_end 0' _ "$HERE/telemetry.sh" "$T/lx" "$p"
		[ "$status" -eq 0 ]
		[ "$(wc -l <"$T/lx/host.jsonl")" -eq 2 ]
		json_ok "$T/lx/host.jsonl"
		# first sample: no cpu_busy (needs a previous one), the rest as read
		sed -n 1p "$T/lx/host.jsonl" | sed -E 's/"ts":"[^"]*"/"ts":"T"/' >"$T/first"
		[ "$(cat "$T/first")" = '{"ts":"T","load1":0.52,"load5":1,"load15":0.1,"mem_available_bytes":8192000000,"swap_used_bytes":1536000,"psi_cpu_some_avg10":0.5,"psi_mem_some_avg10":0,"psi_io_some_avg10":12.25}' ]
		# last sample: busy = 200 of the 400 new ticks were not idle = 0.5
		sed -n 2p "$T/lx/host.jsonl" | rg -q '"cpu_busy":0.5,"load1":0.52'
		grep -q '"mem_total_bytes": 16384000000,' "$T/lx/manifest.json"
		grep -q '"host": true' "$T/lx/manifest.json"
	done
}
