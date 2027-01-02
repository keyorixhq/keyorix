#!/usr/bin/env bash
# collect.sh — once a minute, one line of server-side measurements for the
# long soak (README.md). Runs on the server host, next to the server and its
# PostgreSQL; plain text only, about 1440 lines (~0.6 MB) per day.
#
# Output in $KXC_OUT:
#   collect.tsv  one line per minute, columns named in its header line
#   events.tsv   audit checkpoints, re-walk cycles, panics and errors from the
#                server's journal; STOP lines written by this script
#   STOPPED      present once a stop condition fired (disk below
#                $KXC_STOP_FREE_PCT or the server down); nothing is restarted
#
# Settings (environment):
#   KXC_OUT             output directory (required)
#   KXC_UNIT            systemd unit of the server (required)
#   KXC_METRICS_URL     e.g. https://127.0.0.1:443/metrics (required)
#   KXC_METRICS_TOKEN   file holding the metrics bearer token (required)
#   KXC_CA              the server's certificate file (required)
#   KXC_DATA_DIR        filesystem the disk check watches (default /var/lib)
#   KXC_PSQL            psql command line reaching the server's database as a
#                       superuser, e.g. "sudo -u postgres psql -d keyorix"
#                       (word-split on spaces)
#   KXC_PG_CGROUP       count only postgres processes whose cgroup path
#                       contains this text (default: every postgres process)
#   KXC_STOP_FREE_PCT   stop the server below this free-disk share (default 15)
#   KXC_INTERVAL        seconds between samples (default 60)
#   KXC_ONCE            1 = take one sample and exit (used by tests)
set -euo pipefail

: "${KXC_OUT:?}" "${KXC_UNIT:?}" "${KXC_METRICS_URL:?}" "${KXC_METRICS_TOKEN:?}" "${KXC_CA:?}" "${KXC_PSQL:?}"
DATA_DIR=${KXC_DATA_DIR:-/var/lib}
STOP_PCT=${KXC_STOP_FREE_PCT:-15}
INTERVAL=${KXC_INTERVAL:-60}
read -r -a PSQL <<<"$KXC_PSQL"
mkdir -p "$KXC_OUT"
TSV=$KXC_OUT/collect.tsv
EVENTS=$KXC_OUT/events.tsv

log() { printf '[%s] collect: %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

# Histogram bucket bounds of keyorix_http_request_duration_seconds
# (prometheus.DefBuckets), summed over every route and method.
BUCKETS=(0.005 0.01 0.025 0.05 0.1 0.25 0.5 1 2.5 5 10 +Inf)

header() {
	local h="ts rss_kb threads fds cpu_ticks goroutines heap_inuse_bytes pool_in_use pool_idle pool_wait_total"
	h+=" req_total req_2xx req_4xx req_5xx req_429"
	local b
	for b in "${BUCKETS[@]}"; do h+=" dur_le_$b"; done
	h+=" dur_sum ckpt_ok ckpt_err ckpt_dur_sum"
	h+=" db_bytes audit_rows versions_live access_logs_live sessions_live wal_bytes pg_conns pg_rss_kb"
	h+=" host_mem_avail_kb host_cpu_total host_cpu_steal disk_avail_kb disk_free_pct"
	printf '%s\n' "$h" | tr ' ' '\t'
}

# metrics prints the /metrics-derived columns in header order ("-" when the
# scrape failed, so a gap is visible and never read as zero).
metrics() {
	local body
	# The token goes to curl on stdin (printf is a builtin), never on its
	# command line, where any local user could read it.
	if ! body=$(printf 'header = "Authorization: Bearer %s"\n' "$(<"$KXC_METRICS_TOKEN")" |
		curl -fsS --max-time 10 --cacert "$KXC_CA" -K - "$KXC_METRICS_URL"); then
		local n=$((5 + 5 + ${#BUCKETS[@]} + 4)) i out=""
		for ((i = 0; i < n; i++)); do out+=$'\t-'; done
		printf '%s' "${out:1}"
		return
	fi
	awk -v buckets="${BUCKETS[*]}" '
	function val(line) { n = split(line, f, " "); return f[n] + 0 }
	/^go_goroutines / { gor = val($0) }
	/^go_memstats_heap_inuse_bytes / { heap = val($0) }
	/^keyorix_db_pool_connections\{/ && /state="in_use"/ { inuse += val($0) }
	/^keyorix_db_pool_connections\{/ && /state="idle"/ { idle += val($0) }
	/^keyorix_db_pool_wait_total\{/ { waits += val($0) }
	/^keyorix_http_requests_total\{/ {
		v = val($0); tot += v
		if (match($0, /status="[0-9]+"/)) {
			s = substr($0, RSTART + 8, 3)
			if (s ~ /^2/) s2 += v; else if (s ~ /^4/) s4 += v; else if (s ~ /^5/) s5 += v
			if (s == "429") s429 += v
		}
	}
	/^keyorix_http_request_duration_seconds_bucket\{/ {
		if (match($0, /le="[^"]+"/)) { le = substr($0, RSTART + 4, RLENGTH - 5); bk[le] += val($0) }
	}
	/^keyorix_http_request_duration_seconds_sum/ { dsum += val($0) }
	/^keyorix_scheduler_runs_total\{/ && /scheduler="audit_checkpoint"/ {
		if ($0 ~ /outcome="(ok|success)"/) cok += val($0); else cerr += val($0)
	}
	/^keyorix_scheduler_run_duration_seconds_sum\{/ && /scheduler="audit_checkpoint"/ { cdur += val($0) }
	END {
		printf "%d\t%d\t%d\t%d\t%d", gor, heap, inuse, idle, waits
		printf "\t%d\t%d\t%d\t%d\t%d", tot, s2, s4, s5, s429
		nb = split(buckets, b, " ")
		for (i = 1; i <= nb; i++) printf "\t%d", bk[b[i]]
		printf "\t%.3f\t%d\t%d\t%.3f", dsum, cok, cerr, cdur
	}' <<<"$body"
}

psql_val() { "${PSQL[@]}" -XAtqc "$1" 2>/dev/null || echo "-"; }

sample() {
	local ts pid rss=- thr=- fds=- cpu=- pgrss=0
	ts=$(date +%s)
	pid=$(systemctl show -P MainPID "$KXC_UNIT" 2>/dev/null || echo 0)
	if [[ $pid != 0 && -r /proc/$pid/status ]]; then
		# the server may exit between the -r test and these reads: that is the
		# moment of a crash, and the collector must survive it
		rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$pid/status" 2>/dev/null || echo -)
		thr=$(awk '/^Threads:/ {print $2}' "/proc/$pid/status" 2>/dev/null || echo -)
		fds=$(find "/proc/$pid/fd" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)
		cpu=$(awk '{print $14 + $15}' "/proc/$pid/stat" 2>/dev/null || echo -)
		[[ -n $rss ]] || rss=-
		[[ -n $thr ]] || thr=-
		[[ -n $cpu ]] || cpu=-
	fi
	# PostgreSQL resident memory: the processes named postgres on this host,
	# optionally only those in one cgroup (one database container of several).
	local p
	for p in $(pgrep -x postgres || true); do
		[[ -z ${KXC_PG_CGROUP:-} ]] || grep -qF "$KXC_PG_CGROUP" "/proc/$p/cgroup" 2>/dev/null || continue
		pgrss=$((pgrss + $(awk '/^VmRSS:/ {print $2}' "/proc/$p/status" 2>/dev/null || echo 0)))
	done
	local m db
	m=$(metrics)
	db=$(psql_val "select pg_database_size(current_database()),
		coalesce((select max(id) from audit_events), 0),
		coalesce((select n_live_tup from pg_stat_user_tables where relname = 'secret_versions'), 0),
		coalesce((select n_live_tup from pg_stat_user_tables where relname = 'secret_access_logs'), 0),
		coalesce((select n_live_tup from pg_stat_user_tables where relname = 'sessions'), 0),
		(select coalesce(sum(size), 0) from pg_ls_waldir()),
		(select count(*) from pg_stat_activity where datname = current_database())" | tr '|' '\t')
	[[ $db == "-" ]] && db=$'-\t-\t-\t-\t-\t-\t-'
	local memav cpuline tot steal dfa dfp
	memav=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
	# /proc/stat cpu: user nice system idle iowait irq softirq steal
	read -r -a cpuline < <(head -1 /proc/stat)
	tot=0
	for p in "${cpuline[@]:1:8}"; do tot=$((tot + p)); done
	steal=${cpuline[8]}
	read -r dfa dfp < <(df -Pk "$DATA_DIR" 2>/dev/null | awk 'NR == 2 { print $4, int(100 * $4 / $2) }') || true
	if [[ ! ${dfp:-} =~ ^[0-9]+$ ]]; then
		log "df $DATA_DIR gave no usable free share (${dfp:-empty}); not checking the disk stop condition this sample"
		dfa=- dfp=-
	fi
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
		"$ts" "$rss" "$thr" "$fds" "$cpu" "$m" "$db" "$pgrss" "$memav" "$tot" "$steal" "$dfa" "$dfp" >>"$TSV"
	echo "$dfp"
}

# journal_events copies the audit scheduler's and any panic/error lines since
# the last sample into events.tsv: unix_ts kind text.
journal_events() {
	local since=$1 until=$2
	journalctl -u "$KXC_UNIT" --since "@$since" --until "@$until" -o short-unix --no-pager -q 2>/dev/null |
		awk '
		/Audit checkpoint written/ { k = "checkpoint" }
		/Audit rolling verification/ && /cycle complete: true/ { k = "rewalk_complete" }
		/Audit rolling verification/ && /cycle complete: false/ { k = "rewalk_step" }
		/Audit-checkpoint scheduler enabled/ { k = "checkpoint_config" }
		/panic|PANIC|fatal|FATAL/ { k = "panic" }
		/level=error|ERROR|[Ee]rror:/ && k == "" { k = "error" }
		k != "" { ts = int($1); $1 = ""; $2 = ""; $3 = ""; sub(/^ +/, ""); gsub(/\t/, " "); printf "%d\t%s\t%.300s\n", ts, k, $0; k = "" }
		' >>"$EVENTS" || true
}

stop_all() {
	local why=$1
	log "STOP: $why"
	printf '%s\tSTOP\t%s\n' "$(date +%s)" "$why" >>"$EVENTS"
	printf '%s\n' "$why" >"$KXC_OUT/STOPPED"
	systemctl stop "$KXC_UNIT" || log "could not stop $KXC_UNIT"
}

[[ -s $TSV ]] || header >"$TSV"
log "sampling $KXC_UNIT every ${INTERVAL}s into $KXC_OUT (stop below ${STOP_PCT}% free disk)"
last=$(date +%s)
# The restart baseline is taken once and kept, so a restart that happened while
# the collector itself was down is still seen after it comes back.
if [[ -s $KXC_OUT/restarts0 ]]; then
	restarts0=$(<"$KXC_OUT/restarts0")
else
	restarts0=$(systemctl show -P NRestarts "$KXC_UNIT")
	printf '%s\n' "$restarts0" >"$KXC_OUT/restarts0"
fi
while :; do
	now=$(date +%s)
	free=$(sample)
	journal_events "$last" "$now"
	last=$now
	restarts=$(systemctl show -P NRestarts "$KXC_UNIT")
	if [[ -e $KXC_OUT/STOPPED ]]; then
		log "stopped earlier ($(cat "$KXC_OUT/STOPPED")); still sampling, not restarting anything"
	elif [[ $free =~ ^[0-9]+$ ]] && ((free < STOP_PCT)); then
		stop_all "disk free ${free}% < ${STOP_PCT}% on $DATA_DIR"
	elif ((restarts > restarts0)) || ! systemctl is-active -q "$KXC_UNIT"; then
		# The shipped unit restarts a crashed server after 30 s (Restart=always);
		# the soak treats any exit as "server down": stop the unit so the state it
		# failed in stays as it is, and keep everything.
		stop_all "server $KXC_UNIT went down (restarts $restarts0 -> $restarts, state $(systemctl is-active "$KXC_UNIT" || true))"
	fi
	[[ ${KXC_ONCE:-0} == 1 ]] && exit 0
	sleep $((INTERVAL - ($(date +%s) - now) > 0 ? INTERVAL - ($(date +%s) - now) : 1))
done
