#!/usr/bin/env bash
# telemetry.sh -- bash writer of run telemetry, schema 1 (ENG-TELEM-2, step T6).
# shellcheck disable=SC1003,SC2015,SC2018,SC2019 # SC2018/9: ASCII-only case folding on purpose
# Source it; it defines functions and changes no shell option. It writes the same
# files as the Go engine (corobix-private engine/telemetry, docs/design/
# 2026-12-11-run-telemetry-schema.md): manifest.json, host.jsonl, events.jsonl,
# results.jsonl, into one directory per run. Read them with `crbx-fz record report DIR`.
#
# OPT-IN: nothing is written, printed or created unless RUN_TELEMETRY_DIR is set.
# With it unset every function returns 0 at once and prints nothing.
#
#   tm_start [DIR [ARGV...]]   create DIR (default $RUN_TELEMETRY_DIR), write manifest.json
#                              and one host sample; ARGV is the command line, cut down
#   tm_event KIND PHASE ID [KEY=VAL...]
#                              KIND is start, end or note; a start and an end belong
#                              together when PHASE and ID match
#   tm_result ID WORD [KEY=VAL...]
#                              WORD is an outcome word (see _tm_outcome); KEY is one of
#                              kind (default $TM_KIND or fuzz), wall_s, execs,
#                              execs_per_sec, new_interesting
#   tm_end [EXIT_CODE]         final host sample, manifest.json again with end and exit_code
#
# Telemetry never stops the run it records: a failure is reported on stderr and the
# function returns non-zero (1 = could not write, 2 = refused input), so a caller
# that must not care writes `tm_event ... || :`. Refused text is never repeated in
# the message: it may be what must not be written. Works with bash 3.2 and 5, no jq.
#
# Not written by this writer (the Go recorder does): interval sampling, disk_busy,
# cpu_temp_c, price_per_hour_eur, events_rejected.

TM_ENGINE_VERSION="bash-telemetry/1"
_TM_PROC="${_TM_PROC:-/proc}" # a test points this at a fake /proc

_tm_warn() { echo "telemetry: $*" >&2; }

# _tm_on: telemetry is enabled AND tm_start made a directory.
_tm_on() { [ -n "${RUN_TELEMETRY_DIR:-}" ] && [ -n "${_TM_DIR:-}" ]; }

# tm_esc STRING: the inside of a JSON string, as Go's encoding/json writes it with
# HTML escaping off: \" \\ \n \r \t \b \f, other control characters below 0x20 as
# \u00XX, U+2028/U+2029 as  / , everything else (valid UTF-8) as it is.
# Bytes that are not valid UTF-8 become � (one per byte; Go writes one per bad sequence).
tm_esc() {
	local s=$1 out="" c i=0 n ord hex u2028 u2029 rep
	case $s in
	*[!A-Za-z0-9\ _.:/@#,+%=\<\>\(\)\*\[\]-]*) ;;
	*) printf '%s' "$s"; return 0 ;;
	esac
	local LC_ALL=C
	n=${#s}
	while [ "$i" -lt "$n" ]; do
		c=${s:i:1}
		i=$((i + 1))
		case $c in
		'"') out="$out"'\"' ;;
		'\') out="$out"'\\' ;;
		$'\n') out="$out"'\n' ;;
		$'\r') out="$out"'\r' ;;
		$'\t') out="$out"'\t' ;;
		$'\b') out="$out"'\b' ;;
		$'\f') out="$out"'\f' ;;
		*)
			if [[ $c == [[:cntrl:]] ]] && [ "$c" != $'\177' ]; then
				ord=$(printf '%d' "'$c")
				printf -v hex '\\u%04x' "$ord"
				out="$out$hex"
			else
				out="$out$c"
			fi
			;;
		esac
	done
	u2028=$'\xe2\x80\xa8' u2029=$'\xe2\x80\xa9'
	rep=' '; out=${out//"$u2028"/"$rep"}
	rep=' '; out=${out//"$u2029"/"$rep"}
	# Valid UTF-8 passes through; anything else is made valid.
	if ! printf '%s' "$out" | iconv -f UTF-8 -t UTF-8 >/dev/null 2>&1; then
		local j=0 m=${#out} fixed="" d
		while [ "$j" -lt "$m" ]; do
			d=${out:j:1}
			j=$((j + 1))
			case $d in
			[$'\001'-$'\177']) fixed="$fixed$d" ;;
			*) fixed="$fixed"'�' ;;
			esac
		done
		out=$fixed
	fi
	printf '%s' "$out"
}

# ---- time ---------------------------------------------------------------------

_tm_clock_detect() {
	local t
	t=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ 2>/dev/null)
	if [[ $t =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$ ]]; then
		_TM_CLOCK=gnu
	elif command -v perl >/dev/null 2>&1 && perl -MTime::HiRes -e1 2>/dev/null; then
		_TM_CLOCK=perl
	else
		_TM_CLOCK=sec
	fi
}

# _tm_now: UTC with milliseconds, 2026-12-11T10:00:00.000Z. A test replaces this function.
_tm_now() {
	[ -n "${_TM_CLOCK:-}" ] || _tm_clock_detect
	case $_TM_CLOCK in
	gnu) date -u +%Y-%m-%dT%H:%M:%S.%3NZ ;;
	perl) perl -MTime::HiRes=gettimeofday -MPOSIX=strftime -e '($s,$u)=gettimeofday; printf "%s.%03dZ\n", strftime("%Y-%m-%dT%H:%M:%S",gmtime($s)), $u/1000' ;;
	*) echo "$(date -u +%Y-%m-%dT%H:%M:%S).000Z" ;;
	esac
}

# ---- numbers --------------------------------------------------------------------

# _tm_float X: a decimal number as Go writes a float64: no trailing zeros, no "5.".
_tm_float() {
	local x=$1
	case $x in
	*.*) x=${x%"${x##*[!0]}"}; x=${x%.} ;;
	esac
	printf '%s' "$x"
}

# _tm_wall X: seconds kept to two decimals, shortest form (90.25, 5, 0.5).
_tm_wall() {
	local x=$1 int frac third cents c
	[[ $x =~ ^[0-9]{1,12}(\.[0-9]+)?$ ]] || return 1
	int=${x%%.*}
	frac=""
	case $x in *.*) frac=${x#*.} ;; esac
	frac="${frac}000"
	third=${frac:2:1}
	cents=$((10#$int * 100 + 10#${frac:0:2}))
	[ "$third" -ge 5 ] && cents=$((cents + 1))
	c=$((cents % 100))
	if [ "$c" -eq 0 ]; then
		printf '%s' "$((cents / 100))"
	elif [ $((c % 10)) -eq 0 ]; then
		printf '%s.%s' "$((cents / 100))" "$((c / 10))"
	else
		printf '%s.%02d' "$((cents / 100))" "$c"
	fi
}

# ---- text limits (schema "Limits of the text") -----------------------------------

_tm_ok_name() { [ "${#1}" -le 64 ] && [[ $1 =~ ^[A-Za-z0-9_.:-]+$ ]]; }
_tm_ok_id() { [ "${#1}" -le 200 ] && [[ $1 =~ ^[][A-Za-z0-9_.:/@#,+*()-]+$ ]]; }
_tm_ok_value() { [ "$1" = "<dropped>" ] || { [ "${#1}" -le 64 ] && [[ $1 =~ ^[A-Za-z0-9_.:/@#,+%-]*$ ]]; }; }

# _tm_secret_name NAME: a field whose name says it holds a secret never has its value written.
_tm_secret_name() {
	local lc re='token|secret|passw|passphrase|credential|api[-_]?key|private[-_]?key|auth|cookie'
	lc=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
	[[ $lc =~ $re ]]
}

# _tm_fields KEY=VAL...: sets _TM_FIELDS to `,"fields":{...}` (empty without fields), keys sorted,
# the last of a repeated key wins. Returns 2 for anything outside the limits.
_tm_fields() {
	_TM_FIELDS=""
	[ $# -gt 0 ] || return 0
	local kv k v line prev="" body="" before="" count=0 clean=""
	for kv in "$@"; do
		case $kv in *=*) ;; *) _tm_warn "a field is not KEY=VAL"; return 2 ;; esac
		k=${kv%%=*}
		v=${kv#*=}
		_tm_ok_name "$k" || { _tm_warn "bad field name"; return 2; }
		if _tm_secret_name "$k"; then v="<dropped>"; fi
		_tm_ok_value "$v" || { _tm_warn "bad value of a field"; return 2; }
		clean="$clean$k=$v"$'\n'
	done
	while IFS= read -r line; do
		[ -n "$line" ] || continue
		k=${line%%=*}
		v=${line#*=}
		if [ "$k" = "$prev" ]; then
			body=$before # the later value of the same key replaces the earlier one
			count=$((count - 1))
		fi
		before=$body
		body="$body${body:+,}\"$k\":\"$v\""
		count=$((count + 1))
		prev=$k
	done < <(printf '%s' "$clean" | LC_ALL=C sort -s -t= -k1,1)
	[ "$count" -le 8 ] || { _tm_warn "more than 8 fields"; return 2; }
	_TM_FIELDS=",\"fields\":{$body}"
}

# _tm_append FILE LINE: one write to a file opened for appending.
_tm_append() {
	if ! printf '%s\n' "$2" >>"$_TM_DIR/$1" 2>/dev/null; then
		_tm_warn "cannot write $1"
		return 1
	fi
}

# ---- outcome words ----------------------------------------------------------------

# _tm_outcome WORD: the word as results.jsonl keeps it. The eight unified words
# (engine/outcome) stay as they are; the oracle-health words map as the engine's
# outcome.Table says; the words of plant and health are kept as written, as the Go
# writer does (ok, failed, not-built, inconclusive, killed, control-ok, control-FAIL:X).
# Anything else is an error (return 2): never guessed.
_tm_outcome() {
	case $1 in
	killed-by-seeds | killed-by-fuzz | survived | harness-error | control-failed | wrong-marker | skip | known-blind) printf '%s' "$1" ;;
	DETECTED | BLIND-FIXED) printf 'killed-by-seeds' ;;
	MISSED) printf 'survived' ;;
	KNOWN-BLIND) printf 'known-blind' ;;
	WRONG-MARKER) printf 'wrong-marker' ;;
	CONTROL-RED) printf 'control-failed' ;;
	PLANT-STALE | PLANT-BROKEN) printf 'harness-error' ;;
	SKIP) printf 'skip' ;;
	ok | failed | not-built | inconclusive | killed | control-ok) printf '%s' "$1" ;;
	control-FAIL:?*) printf '%s' "$1" ;;
	*) return 2 ;;
	esac
}

# ---- host ---------------------------------------------------------------------------

_tm_cores() {
	local n
	n=$(nproc 2>/dev/null) || n=$(sysctl -n hw.ncpu 2>/dev/null) || n=$(getconf _NPROCESSORS_ONLN 2>/dev/null) || n=""
	[[ $n =~ ^[0-9]+$ ]] && [ "$n" -ge 1 ] || n=1
	printf '%s' "$n"
}

_tm_mem_total() {
	local k v rest n=""
	if [ -r "$_TM_PROC"/meminfo ]; then
		while read -r k v rest; do
			[ "$k" = "MemTotal:" ] && { n=$((v * 1024)); break; }
		done <"$_TM_PROC"/meminfo
	else
		n=$(sysctl -n hw.memsize 2>/dev/null) || n=""
	fi
	[[ $n =~ ^[0-9]+$ ]] && [ "$n" -gt 0 ] && printf '%s' "$n"
	return 0
}

_tm_psi() { # _tm_psi FILE: avg10 of the "some" line
	local line
	[ -r "$1" ] || return 0
	read -r line <"$1" || return 0
	line=${line#*avg10=}
	_tm_float "${line%% *}"
}

# _tm_sample: one line of host.jsonl (Linux only).
_tm_sample() {
	[ -r "$_TM_PROC"/loadavg ] || return 0
	local line k v rest l1 l5 l15 avail="" swt="" swf="" p
	local user nice sys idle iow irq sirq steal total busy_idle dt di b
	line="{\"ts\":\"$(_tm_now)\""
	read -r _ user nice sys idle iow irq sirq steal _ <"$_TM_PROC"/stat 2>/dev/null
	total=$((${user:-0} + ${nice:-0} + ${sys:-0} + ${idle:-0} + ${iow:-0} + ${irq:-0} + ${sirq:-0} + ${steal:-0}))
	busy_idle=$((${idle:-0} + ${iow:-0}))
	if [ -n "${_TM_CPU_TOTAL:-}" ]; then
		dt=$((total - _TM_CPU_TOTAL))
		di=$((busy_idle - _TM_CPU_IDLE))
		if [ "$dt" -gt 0 ] && [ "$di" -ge 0 ] && [ "$di" -le "$dt" ]; then
			b=$(((dt - di) * 10000 / dt))
			line="$line,\"cpu_busy\":$(_tm_float "$((b / 10000)).$(printf '%04d' "$((b % 10000))")")"
		fi
	fi
	_TM_CPU_TOTAL=$total
	_TM_CPU_IDLE=$busy_idle
	read -r l1 l5 l15 _ <"$_TM_PROC"/loadavg
	line="$line,\"load1\":$(_tm_float "$l1"),\"load5\":$(_tm_float "$l5"),\"load15\":$(_tm_float "$l15")"
	if [ -r "$_TM_PROC"/meminfo ]; then
		while read -r k v rest; do
			case $k in
			MemAvailable:) avail=$((v * 1024)) ;;
			SwapTotal:) swt=$v ;;
			SwapFree:) swf=$v ;;
			esac
		done <"$_TM_PROC"/meminfo
		[ -z "$avail" ] || line="$line,\"mem_available_bytes\":$avail"
		[ -z "$swt" ] || [ -z "$swf" ] || line="$line,\"swap_used_bytes\":$(((swt - swf) * 1024))"
	fi
	p=$(_tm_psi "$_TM_PROC"/pressure/cpu); [ -z "$p" ] || line="$line,\"psi_cpu_some_avg10\":$p"
	p=$(_tm_psi "$_TM_PROC"/pressure/memory); [ -z "$p" ] || line="$line,\"psi_mem_some_avg10\":$p"
	p=$(_tm_psi "$_TM_PROC"/pressure/io); [ -z "$p" ] || line="$line,\"psi_io_some_avg10\":$p"
	_tm_append host.jsonl "$line}"
}

# ---- manifest -------------------------------------------------------------------------

# _tm_command_json ARGV...: the command line cut down as args.go does, stricter: the base
# name of the command, "--", flag names (a "=value" becomes "=<dropped>"), and nothing else.
_tm_command_json() {
	local a name out="" base i=0
	for a in "$@"; do
		if [ $i -eq 0 ]; then
			base=${a##*/}
			if [[ $base =~ ^[A-Za-z0-9_.+-]{1,64}$ ]] && ! _tm_secret_name "$base"; then a=$base; else a="<dropped>"; fi
		else
			name=${a%%=*}
			if [ "$a" = "--" ]; then
				:
			elif [[ $name =~ ^--[A-Za-z][A-Za-z0-9-]{0,40}$ ]] || [[ $name =~ ^-[A-Za-z]$ ]]; then
				case $a in *=*) a="$name=<dropped>" ;; esac
			else
				a="<dropped>"
			fi
		fi
		i=$((i + 1))
		out="$out${out:+, }\"$(tm_esc "$a")\""
	done
	printf '%s' "$out"
}

# _tm_manifest [END EXIT_CODE]: replaces manifest.json; a reader sees the old or the new one.
_tm_manifest() {
	local end=${1:-} code=${2:-} tmp="$_TM_DIR/manifest.json.tmp" sampling
	if [ -r "$_TM_PROC"/loadavg ]; then
		sampling='{"host": true, "note": "bash writer: one host sample at the start and one at the end, no interval sampling"}'
	else
		sampling='{"host": false, "note": "the host is sampled on Linux only: no host.jsonl, only the manifest, events and results"}'
	fi
	{
		printf '{\n  "schema": 1,\n  "host": {\n    "cores": %s,\n' "$_TM_HOST_CORES"
		[ -z "$_TM_HOST_MEM" ] || printf '    "mem_total_bytes": %s,\n' "$_TM_HOST_MEM"
		printf '    "os": "%s",\n    "arch": "%s",\n    "go_version": "none"\n  },\n' "$_TM_HOST_OS" "$_TM_HOST_ARCH"
		printf '  "engine": {\n    "version": "%s",\n    "commit": "%s"\n  },\n' "$TM_ENGINE_VERSION" "$_TM_COMMIT"
		printf '  "command": [%s],\n  "start": "%s",\n' "$_TM_CMD" "$_TM_START"
		[ -z "$end" ] || printf '  "end": "%s",\n' "$end"
		[ -z "$code" ] || printf '  "exit_code": %s,\n' "$code"
		printf '  "sampling": %s\n}\n' "$sampling"
	} >"$tmp" 2>/dev/null && mv -f "$tmp" "$_TM_DIR/manifest.json" 2>/dev/null || {
		_tm_warn "cannot write manifest.json"
		return 1
	}
}

# ---- the four calls -----------------------------------------------------------------

tm_start() {
	[ -n "${RUN_TELEMETRY_DIR:-}" ] || return 0
	local dir=${1:-$RUN_TELEMETRY_DIR} arch os
	[ $# -eq 0 ] || shift
	_TM_DIR=""
	mkdir -p "$dir" 2>/dev/null && dir=$(cd "$dir" 2>/dev/null && pwd) || {
		_tm_warn "cannot create the telemetry directory"
		return 1
	}
	_tm_clock_detect
	os=$(uname -s | tr 'A-Z' 'a-z')
	arch=$(uname -m)
	case $arch in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
	[[ $os =~ ^[a-z0-9_.-]+$ ]] || os=unknown
	[[ $arch =~ ^[A-Za-z0-9_.-]+$ ]] || arch=unknown
	_TM_HOST_CORES=$(_tm_cores)
	_TM_HOST_MEM=$(_tm_mem_total)
	_TM_HOST_OS=$os
	_TM_HOST_ARCH=$arch
	_TM_COMMIT=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --short=12 HEAD 2>/dev/null) || _TM_COMMIT=""
	[ -n "$_TM_COMMIT" ] || _TM_COMMIT=unknown
	if [ $# -gt 0 ]; then _TM_CMD=$(_tm_command_json "$@"); else _TM_CMD=$(_tm_command_json "$0"); fi
	_TM_START=$(_tm_now)
	_TM_CPU_TOTAL=""
	_TM_DIR=$dir
	export _TM_DIR
	if ! _tm_manifest; then _TM_DIR=""; return 1; fi
	_tm_sample
	return 0
}

tm_event() {
	_tm_on || return 0
	if [ $# -lt 3 ]; then _tm_warn "tm_event needs KIND PHASE ID"; return 2; fi
	local kind=$1 phase=$2 id=$3
	shift 3
	case $kind in start | end | note) ;; *) _tm_warn "event: kind is not start, end or note"; return 2 ;; esac
	_tm_ok_name "$phase" || { _tm_warn "event: bad phase"; return 2; }
	_tm_ok_id "$id" || { _tm_warn "event: bad id"; return 2; }
	_tm_fields "$@" || return 2
	_tm_append events.jsonl "{\"ts\":\"$(_tm_now)\",\"phase\":\"$phase\",\"event\":\"$kind\",\"id\":\"$(tm_esc "$id")\"$_TM_FIELDS}"
}

tm_result() {
	_tm_on || return 0
	if [ $# -lt 2 ]; then _tm_warn "tm_result needs ID WORD"; return 2; fi
	local id=$1 word=$2 kind=${TM_KIND:-fuzz} wall=0 execs="" eps="" newi="" kv v outcome line
	shift 2
	for kv in "$@"; do
		v=${kv#*=}
		case $kv in
		kind=*) kind=$v ;;
		wall_s=*) wall=$(_tm_wall "$v") || { _tm_warn "result: bad wall_s"; return 2; } ;;
		execs=*) execs=$v ;;
		execs_per_sec=*) eps=$v ;;
		new_interesting=*) newi=$v ;;
		*) _tm_warn "result: unknown key"; return 2 ;;
		esac
	done
	for v in "$execs" "$eps" "$newi"; do
		[ -z "$v" ] || [[ $v =~ ^[0-9]{1,18}$ ]] || { _tm_warn "result: bad count"; return 2; }
	done
	outcome=$(_tm_outcome "$word") || { _tm_warn "result: the outcome word is not in the vocabulary"; return 2; }
	_tm_ok_name "$kind" || { _tm_warn "result: bad kind"; return 2; }
	_tm_ok_id "$id" || { _tm_warn "result: bad id"; return 2; }
	_tm_ok_name "$outcome" || { _tm_warn "result: bad outcome"; return 2; }
	line="{\"kind\":\"$kind\",\"id\":\"$(tm_esc "$id")\",\"outcome\":\"$outcome\",\"wall_s\":$wall"
	[ -z "$execs" ] || line="$line,\"execs\":$((10#$execs))"
	[ -z "$eps" ] || line="$line,\"execs_per_sec\":$((10#$eps))"
	[ -z "$newi" ] || line="$line,\"new_interesting\":$((10#$newi))"
	_tm_append results.jsonl "$line}"
}

tm_end() {
	_tm_on || return 0
	local code=${1:-} end
	if [ -n "$code" ] && ! [[ $code =~ ^[0-9]{1,3}$ ]]; then _tm_warn "tm_end: exit code is not a number"; code=""; fi
	[ -z "$code" ] || code=$((10#$code))
	_tm_sample
	end=$(_tm_now)
	_tm_manifest "$end" "$code"
	local rc=$?
	_TM_DIR=""
	return $rc
}
