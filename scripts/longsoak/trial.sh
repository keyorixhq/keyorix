#!/usr/bin/env bash
# trial.sh — the short rehearsal of the long soak on one machine (README.md,
# "Trial"): a CPU ramp to find the heavy rate, then the light server and the
# heavy server one after the other, each with its own PostgreSQL, collector,
# generator and online verify, then optional runs of deliberately broken
# server binaries to show that the report names the fault. Everything lives
# on a loop-mounted file system of fixed size, so the disk limit is real and
# clean-up is one unmount.
#
# Run as an ordinary user with passwordless sudo, docker and systemd.
#
# Settings (environment):
#   KXT_ROOT        mount point of the trial file system (required; created)
#   KXT_SIZE        size of that file system (default 1500M)
#   KXT_BIN         keyorix-server binary under test (required)
#   KXT_KXSOAK      kxsoak binary (required)
#   KXT_PLANTS      space-separated NAME=BINARY runs after the main phases
#                   (optional; each runs at the heavy rate)
#   KXT_PHASE_MIN   minutes per main phase (default 30)
#   KXT_PLANT_MIN   minutes per plant run (default 10)
#   KXT_LIGHT_RPS   light rate (default 1)
#   KXT_TARGET_CPU  heavy target, percent of one core for server plus
#                   database (default 55)
#   KXT_CHECKPOINT  audit checkpoint interval (default 2m; re-walk every 14m)
#   KXT_SERVER_CPU  CPU the server and its database share (default 1)
#   KXT_GEN_CPU     CPU the generator runs on (default 3)
#   KXT_STEPS       only these steps (default "prep ramp light heavy plants report")
#
# `trial.sh cleanup` removes the units, containers, mount and image.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
: "${KXT_ROOT:?}" "${KXT_BIN:?}" "${KXT_KXSOAK:?}"
ROOT=$KXT_ROOT
IMG=$ROOT.img
PHASE_MIN=${KXT_PHASE_MIN:-30}
PLANT_MIN=${KXT_PLANT_MIN:-10}
CKPT=${KXT_CHECKPOINT:-2m}
SCPU=${KXT_SERVER_CPU:-1}
GCPU=${KXT_GEN_CPU:-3}
STEPS=" ${KXT_STEPS:-prep ramp light heavy plants report} "
LOAD=$ROOT/load
PORT=18443

log() { printf '[%s] trial: %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$ROOT/trial.log" >&2; }
die() {
	log "FAILED: $*"
	exit 1
}
step() { [[ $STEPS == *" $1 "* ]]; }

prep() {
	local need avail
	need=$(numfmt --from=iec "${KXT_SIZE:-1500M}")
	avail=$(($(df -Pk "$(dirname "$ROOT")" | awk 'NR == 2 {print $4}') * 1024))
	((avail > need + 1024 * 1024 * 1024)) || {
		echo "trial: need ${KXT_SIZE:-1500M} plus 1 GiB free under $(dirname "$ROOT"), have $((avail >> 20)) MiB" >&2
		exit 1
	}
	[[ -e $IMG ]] && {
		echo "trial: $IMG exists" >&2
		exit 1
	}
	fallocate -l "${KXT_SIZE:-1500M}" "$IMG"
	mkfs.ext4 -q -m 0 "$IMG"
	sudo mkdir -p "$ROOT"
	sudo mount -o loop "$IMG" "$ROOT"
	sudo chown "$(id -u):$(id -g)" "$ROOT"
	mkdir -p "$LOAD"
	log "trial file system $ROOT: $(df -Ph "$ROOT" | awk 'NR == 2 {print $2 " total, " $4 " free"}')"
}

# up NAME BINARY starts a fresh server with its database and collector.
up() {
	local name=$1 bin=$2
	PORT=$((PORT + 1))
	KXI_BIN=$bin KXI_KXSOAK=$KXT_KXSOAK KXI_NAME=$name KXI_CHECKPOINT=$CKPT KXI_ROOT=$ROOT \
		KXI_PORT=$PORT KXI_GRPC_PORT=$((PORT + 1000)) KXI_CPUS=$SCPU \
		"$HERE/install.sh" trial 2>&1 | tee -a "$ROOT/trial.log" >&2
	[[ ${PIPESTATUS[0]} == 0 ]] || die "install $name"
	local d=$ROOT/$name cid
	cid=$(sudo docker inspect -f '{{.Id}}' "kxsoak-pg-$name")
	sudo systemd-run -q --unit "kxsoak-collect-$name" -p RuntimeMaxSec=6h \
		--setenv=KXC_OUT="$d/collect" --setenv=KXC_UNIT="kxsoak-$name.service" \
		--setenv=KXC_METRICS_URL="https://localhost:$PORT/metrics" --setenv=KXC_METRICS_TOKEN="$d/secrets/metrics_token" \
		--setenv=KXC_CA="$d/certs/server.crt" --setenv=KXC_DATA_DIR="$ROOT" --setenv=KXC_PG_CGROUP="$cid" \
		--setenv=KXC_PSQL="docker exec -i kxsoak-pg-$name psql -U postgres -d $name" \
		/bin/bash "$HERE/collect.sh"
	log "$name up on port $PORT, collector running"
}

# down NAME stops the collector (first, so a planned stop is never recorded
# as "server down"), the server and its database; data stays.
down() {
	local name=$1
	sudo systemctl stop "kxsoak-collect-$name.service" 2>/dev/null || true
	sudo systemctl stop "kxsoak-$name.service" 2>/dev/null || true
	sudo docker stop -t 30 "kxsoak-pg-$name" >/dev/null || true
	# The invoking user may read the journal through sudo; the file is its own.
	# shellcheck disable=SC2024
	sudo journalctl -u "kxsoak-$name.service" -o short-unix --no-pager -q >"$ROOT/$name/server-journal.txt" 2>/dev/null || true
	log "$name down; journal saved"
}

# cpu_ns NAME prints the CPU time used so far by the server and its database.
cpu_ns() {
	local name=$1 s cid p
	s=$(systemctl show -p CPUUsageNSec --value "kxsoak-$name.service")
	cid=$(sudo docker inspect -f '{{.Id}}' "kxsoak-pg-$name")
	p=$(sudo awk '/^usage_usec/ {print $2 * 1000}' "/sys/fs/cgroup/system.slice/docker-$cid.scope/cpu.stat")
	echo $((s + p))
}

load() {
	local name=$1 rate=$2 dur=$3
	taskset -c "$GCPU" "$KXT_KXSOAK" load -target "$name=$ROOT/$name/soak-state.json@$rate" \
		-out "$LOAD" -seed 20270102 -duration "$dur" 2>>"$ROOT/trial.log"
}

# step_at RATE measures one ramp step: CPU of server plus database, and from
# the generator's minute lines of that step the mean latency and the requests
# it could not send. Sets PCT, LAT and SAT.
step_at() {
	local rate=$1 c0 c1 n
	load ramp "$rate" 20s # settle at the new rate
	n=$(wc -l <"$LOAD/ramp/load-minutes.tsv")
	c0=$(cpu_ns ramp)
	load ramp "$rate" 60s
	c1=$(cpu_ns ramp)
	PCT=$(((c1 - c0) / 600000000))
	read -r LAT SAT < <(tail -n +$((n + 1)) "$LOAD/ramp/load-minutes.tsv" | awk -F'\t' '
		{ ok += $4; ms += $4 * $5; if (match($7, /saturated=[0-9]+/)) sat += substr($7, RSTART + 10, RLENGTH - 10) }
		END { printf "%d %d\n", ok ? ms / ok : 0, sat }')
}

# ramp raises the rate on a throw-away server until server plus database use
# KXT_TARGET_CPU percent of one core, and interpolates the rate for it. CPU is
# not the only limit: a server whose audit commits or writes queue on the disk
# stops keeping up well below the CPU target. A step is overloaded when the
# generator could not send every request or the mean latency passed 100 ms and
# ten times that of the first step; the heavy rate is then the highest step
# that was not, refined by two halvings.
ramp() {
	local target=${KXT_TARGET_CPU:-55} rate=5 lo=0 lo_pct=0 hi mid base=0 over
	up ramp "$KXT_BIN"
	: >"$ROOT/ramp.tsv"
	overloaded() { ((SAT > 0 || (LAT > 100 && LAT > 10 * base))); }
	record() {
		printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$PCT" "$LAT" "$SAT" "$2" >>"$ROOT/ramp.tsv"
		log "ramp: $1 rps -> ${PCT}% of one core, mean ${LAT} ms, not sent $SAT: $2"
	}
	while :; do
		step_at "$rate"
		((base)) || base=$((LAT > 0 ? LAT : 1))
		over=0
		overloaded && over=1
		if ((over)); then record "$rate" overloaded; elif ((PCT >= target)); then record "$rate" "cpu target"; else record "$rate" ok; fi
		((over || PCT >= target || rate >= 640)) && break
		lo=$rate lo_pct=$PCT
		rate=$((rate * 2))
	done
	hi=$rate
	if ((over)); then
		for _ in 1 2; do
			mid=$(((lo + hi) / 2))
			((mid > lo)) || break
			step_at "$mid"
			if overloaded; then
				record "$mid" overloaded
				hi=$mid
			elif ((PCT >= target)); then
				record "$mid" "cpu target"
				hi=$mid
			else
				record "$mid" ok
				lo=$mid lo_pct=$PCT
			fi
		done
		HEAVY=$lo
	elif ((PCT > lo_pct)); then
		HEAVY=$((lo + (hi - lo) * (target - lo_pct) / (PCT - lo_pct)))
	else
		HEAVY=$hi
	fi
	((HEAVY > 0)) || HEAVY=1
	echo "$HEAVY" >"$ROOT/heavy-rate.txt"
	log "heavy rate: $HEAVY rps (target ${target}% of one core, or the highest step not overloaded)"
	down ramp
	sudo docker rm -f kxsoak-pg-ramp >/dev/null
	sudo rm -rf "$ROOT/ramp/pgdata" # a throw-away database; the disk is shared
	log "ramp database removed: $(df -Ph "$ROOT" | awk 'NR == 2 {print $4 " free"}')"
}

# phase NAME BINARY RATE MINUTES runs one server under load, verifies it
# online while the load still runs, and records the window.
phase() {
	local name=$1 bin=$2 rate=$3 min=$4 t0 t1
	up "$name" "$bin"
	t0=$(date +%s)
	load "$name" "$rate" "${min}m" &
	local lp=$!
	sleep $((min * 60 - 180))
	log "$name: online verify (load still running)"
	"$KXT_KXSOAK" verify -state "$ROOT/$name/soak-state.json" -ledger "$LOAD/$name" -full 2>>"$ROOT/trial.log" ||
		log "$name: verify FAILED (see $LOAD/$name/verify-*.txt)"
	wait "$lp" || log "$name: load exited non-zero"
	t1=$(date +%s)
	printf '%s\t%s\t%s\t%s\n' "$name" "$rate" "$t0" "$t1" >>"$ROOT/phases.tsv"
	down "$name"
}

report() {
	local args=() name rate t0 t1
	while IFS=$'\t' read -r name rate t0 t1; do
		case $name in
		light | heavy) args+=(-server "$name=$ROOT/$name/collect") ;;
		*) "$KXT_KXSOAK" report -server "$name=$ROOT/$name/collect" -load "$LOAD" -out "$ROOT/report-$name" \
			-warmup 2m -project-rate "$rate" 2>>"$ROOT/trial.log" || log "report $name failed" ;;
		esac
	done <"$ROOT/phases.tsv"
	((${#args[@]})) && { "$KXT_KXSOAK" report "${args[@]}" -load "$LOAD" -out "$ROOT/report" -warmup 5m \
		2>>"$ROOT/trial.log" || log "main report failed"; }
	log "reports written"
}

# cleanup removes everything the trial created on this machine: units,
# containers, the mount and its image. Run it after copying the data off.
cleanup() {
	local u
	for u in $(systemctl list-units --all --plain --no-legend 'kxsoak-*' | awk '{print $1}'); do
		sudo systemctl stop "$u" 2>/dev/null || true
		sudo systemctl reset-failed "$u" 2>/dev/null || true
	done
	for u in $(sudo docker ps -a --format '{{.Names}}' --filter name=kxsoak-pg-); do
		sudo docker rm -f "$u" >/dev/null
	done
	mountpoint -q "$ROOT" && sudo umount "$ROOT"
	[[ -d $ROOT ]] && sudo rmdir "$ROOT"
	rm -f "$IMG"
	echo "trial: cleaned up $ROOT and $IMG" >&2
}
if [[ ${1:-} == cleanup ]]; then
	cleanup
	exit 0
fi

step prep && prep
[[ -d $ROOT && -w $ROOT ]] || die "$ROOT not prepared"
HEAVY=$(cat "$ROOT/heavy-rate.txt" 2>/dev/null || echo 0)
step ramp && ramp
step light && phase light "$KXT_BIN" "${KXT_LIGHT_RPS:-1}" "$PHASE_MIN"
step heavy && phase heavy "$KXT_BIN" "$HEAVY" "$PHASE_MIN"
if step plants; then
	for p in ${KXT_PLANTS:-}; do
		phase "${p%%=*}" "${p#*=}" "$HEAVY" "$PLANT_MIN"
	done
fi
step report && report
log "TRIAL DONE"
