#!/usr/bin/env bash
# install.sh — set up one Keyorix server for the long soak (README.md).
#
#   install.sh host    a dedicated Debian 13 host, run as root: PostgreSQL from
#                      apt on the same host, the shipped systemd unit
#                      (deploy/edge/keyorix-server.service) installed
#                      unchanged, TLS on port 443, automatic updates off.
#   install.sh trial   a throwaway instance for the trial, run as an ordinary
#                      user with sudo: its own directory, its own PostgreSQL
#                      container, a transient systemd unit held to the given
#                      CPUs and memory. Differences from host mode are listed
#                      in README.md ("Trial instance").
#
# Both end with a bootstrapped server (first admin, a project, a pool of
# secrets, machine identities) and $DIR/soak-state.json for `kxsoak load`.
#
# Settings (environment):
#   KXI_BIN         keyorix-server binary to install (required)
#   KXI_KXSOAK      kxsoak binary (required)
#   KXI_NAME        server name used in file names and reports (required)
#   KXI_CHECKPOINT  audit checkpoint interval (default 24h; the full re-walk
#                   follows at 7x the interval)
#   KXI_TLS_NAME    extra DNS name for the generated certificate, the name the
#                   generator will verify (default: none)
#   KXI_PUBLIC_URL  base URL the generator will use (default https://localhost:PORT)
#   KXI_SECRETS     secrets in the pool (default 200)
#   KXI_MACHINES    machine identities (default 8)
#   host mode:  KXI_UNIT_FILE (default deploy/edge/keyorix-server.service),
#               KXI_PORT (default 443)
#   trial mode: KXI_ROOT (directory, required), KXI_PORT, KXI_GRPC_PORT
#               (required), KXI_CPUS (default 0), KXI_SERVER_MEM (default
#               1280M), KXI_PG_MEM (default 768M), KXI_PG_IMAGE (default
#               postgres:17-alpine), KXI_PG_MAX_WAL (default 128MB: several
#               instances share a small trial disk)
set -euo pipefail

die() {
	echo "install: $*" >&2
	exit 1
}
log() { printf '[%s] install: %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

MODE=${1:-}
: "${KXI_BIN:?}" "${KXI_KXSOAK:?}" "${KXI_NAME:?}"
[[ $KXI_NAME =~ ^[a-z][a-z0-9]*$ ]] || die "KXI_NAME must be lower-case letters and digits"
CKPT=${KXI_CHECKPOINT:-24h}

# patch_config edits the config `admin init --storage-type postgres` writes.
# Every edit is checked afterwards: a template change must fail here, not
# leave a default in place silently.
patch_config() {
	local f=$1 port=$2 grpc=$3 host=$4 dsn=$5
	sed -i \
		-e "s/^    port: \"8080\"\$/    port: \"$port\"/" \
		-e "s/^    port: \"9090\"\$/    port: \"$grpc\"/" \
		-e "s/^    # host: \"127.0.0.1\"\$/    host: \"$host\"/" \
		-e "s|^    # dsn: \".*\"\$|    dsn: \"$dsn\"|" \
		-e 's/^  require_mfa: true$/  require_mfa: false/' "$f"
	grep -q '^audit_checkpoints:' "$f" || printf '\naudit_checkpoints:\n  schedule: "%s"\n' "$CKPT" >>"$f"
	local want
	for want in "    port: \"$port\"" "    port: \"$grpc\"" "    host: \"$host\"" "    dsn: \"$dsn\"" \
		"  require_mfa: false" "  schedule: \"$CKPT\""; do
		grep -qxF "$want" "$f" || die "config patch did not apply: $want"
	done
}

# first_boot starts the server once outside systemd with a bootstrap token,
# runs `kxsoak bootstrap`, and stops it again. $RUN runs a command as the
# server's user.
first_boot() {
	local dir=$1 port=$2 pass=$3
	log "first boot on port $port"
	(cd "$dir" && exec "${RUN[@]}" env KEYORIX_CONFIG_PATH="$dir/keyorix.yaml" \
		KEYORIX_BOOTSTRAP_TOKEN_FILE="$dir/install-secrets/bootstrap_token" \
		"$SERVER" --passphrase-file="$pass") >"$dir/first-boot.log" 2>&1 &
	local pid=$! i
	for ((i = 0; i < 120; i++)); do
		curl -fsS --max-time 2 --cacert "$dir/certs/server.crt" "https://localhost:$port/health" >/dev/null 2>&1 && break
		kill -0 "$pid" 2>/dev/null || die "server exited on first boot; see $dir/first-boot.log"
		sleep 1
	done
	((i < 120)) || die "server not healthy after 120 s; see $dir/first-boot.log"
	local args=(-name "$KXI_NAME" -base "https://localhost:$port" -ca "$dir/certs/server.crt"
		-state "$dir/soak-state.json" -secrets "${KXI_SECRETS:-200}" -machines "${KXI_MACHINES:-8}")
	[[ -n ${KXI_TLS_NAME:-} ]] && args+=(-tls-name "$KXI_TLS_NAME")
	[[ -n ${KXI_PUBLIC_URL:-} ]] && args+=(-state-base "$KXI_PUBLIC_URL")
	KXS_ADMIN_PASSWORD=$(cat "$dir/install-secrets/admin_password") \
		KXS_BOOTSTRAP_TOKEN=$(cat "$dir/install-secrets/bootstrap_token") \
		"$KXI_KXSOAK" bootstrap "${args[@]}" || die "bootstrap failed"
	"${RUN_KILL[@]}" "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
	log "bootstrapped; state in $dir/soak-state.json"
}

# init_instance writes, patches and migrates the config in $dir.
init_instance() {
	local dir=$1 port=$2 grpc=$3 host=$4 dsn=$5
	local tls=()
	[[ -n ${KXI_TLS_NAME:-} ]] && tls=(--tls-dns-name "$KXI_TLS_NAME")
	(cd "$dir" && "${RUN[@]}" "$SERVER" admin generate-secrets --dir "$dir/install-secrets" >/dev/null)
	(cd "$dir" && "${RUN[@]}" "$SERVER" admin init --config ./keyorix.yaml --storage-type postgres "${tls[@]}" >"$dir/init.log")
	patch_config "$dir/keyorix.yaml" "$port" "$grpc" "$host" "$dsn"
	# With --storage-type postgres, init leaves the key directory to the
	# operator ("create it with mode 0700", says encryption init).
	"${RUN[@]}" install -d -m 0700 "$dir/keys"
	local k
	for k in "encryption init" "migrate"; do
		# shellcheck disable=SC2086 # k is two fixed words
		(cd "$dir" && "${RUN[@]}" env KEYORIX_MASTER_PASSWORD_FILE="$dir/install-secrets/master_password" \
			"$SERVER" admin $k --config ./keyorix.yaml >>"$dir/init.log" 2>&1) || die "admin $k failed; see $dir/init.log"
	done
}

host_mode() {
	[[ $(id -u) == 0 ]] || die "host mode runs as root"
	grep -q '^VERSION_ID="13"' /etc/os-release || die "host mode expects Debian 13"
	local unit=${KXI_UNIT_FILE:-deploy/edge/keyorix-server.service} port=${KXI_PORT:-443}
	local dir=/var/lib/keyorix
	[[ -r $unit ]] || die "unit file $unit not found"
	[[ -e $dir/keyorix.yaml ]] && die "$dir/keyorix.yaml exists; this script only installs fresh"

	log "automatic updates off (a restart mid-soak would be read as a failure)"
	systemctl disable --now unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
	DEBIAN_FRONTEND=noninteractive apt-get install -y -q postgresql curl >/dev/null
	# apt normally starts the cluster, but not where a policy-rc.d forbids it.
	systemctl enable --now postgresql.service
	local i
	for i in $(seq 60); do
		runuser -u postgres -- pg_isready -q && break
		((i < 60)) || die "PostgreSQL did not start"
		sleep 1
	done

	id keyorix >/dev/null 2>&1 || useradd --system --home-dir "$dir" --shell /usr/sbin/nologin keyorix
	install -d -o keyorix -g keyorix -m 0700 "$dir"
	install -m 0755 "$KXI_BIN" /usr/local/bin/keyorix-server
	SERVER=/usr/local/bin/keyorix-server
	RUN=(runuser -u keyorix --)
	RUN_KILL=(kill)

	# Peer authentication over the local socket: the OS user keyorix is the
	# database role keyorix; no password, no network listener involved.
	[[ $(runuser -u postgres -- psql -XAtqc "select 1 from pg_roles where rolname = 'keyorix'") == 1 ]] ||
		runuser -u postgres -- createuser keyorix
	[[ $(runuser -u postgres -- psql -XAtqc "select 1 from pg_database where datname = 'keyorix'") == 1 ]] ||
		runuser -u postgres -- createdb -O keyorix keyorix

	init_instance "$dir" "$port" 9090 "0.0.0.0" "host=/var/run/postgresql user=keyorix dbname=keyorix sslmode=disable"

	# The unit runs without extra capabilities, so port 443 needs the
	# unprivileged-port floor lowered.
	if ((port < 1024)); then
		printf 'net.ipv4.ip_unprivileged_port_start = %d\n' "$port" >/etc/sysctl.d/60-keyorix-soak.conf
		sysctl -q -p /etc/sysctl.d/60-keyorix-soak.conf
	fi
	first_boot "$dir" "$port" "$dir/install-secrets/master_password"

	install -d -m 0700 /etc/keyorix
	install -m 0600 "$dir/install-secrets/master_password" /etc/keyorix/master-password
	rm -f "$dir/install-secrets/master_password" "$dir/install-secrets/bootstrap_token"
	install -m 0644 "$unit" /etc/systemd/system/keyorix-server.service
	systemctl daemon-reload
	systemctl enable --now keyorix-server.service
	# "active" right after start proves nothing: a refused key exits within a
	# second (status 78, not restarted). Wait until it answers on the port.
	for i in $(seq 60); do
		curl -fsS -o /dev/null --cacert "$dir/certs/server.crt" "https://localhost:$port/health" 2>/dev/null && break
		if ((i == 60)) || systemctl -q is-failed keyorix-server.service; then
			systemctl status keyorix-server.service --no-pager -n 20 >&2 || true
			die "keyorix-server.service does not answer on port $port"
		fi
		sleep 1
	done
	log "keyorix-server.service serving on port $port; copy $dir/soak-state.json and $dir/certs/server.crt to the generator, then delete the state and $dir/install-secrets/admin_password here"
}

trial_mode() {
	: "${KXI_ROOT:?}" "${KXI_PORT:?}" "${KXI_GRPC_PORT:?}"
	local dir=$KXI_ROOT/$KXI_NAME pg=kxsoak-pg-$KXI_NAME unit=kxsoak-$KXI_NAME
	local cpus=${KXI_CPUS:-0} image=${KXI_PG_IMAGE:-postgres:17-alpine}
	[[ -e $dir ]] && die "$dir exists"
	mkdir -p "$dir/pgsock" "$dir/pgdata"
	chmod 0777 "$dir/pgsock"
	SERVER=$(realpath "$KXI_BIN") # not copied: several instances share the trial disk
	RUN=()
	RUN_KILL=(kill)

	log "PostgreSQL container $pg (cpus $cpus, memory ${KXI_PG_MEM:-768M})"
	sudo docker run -d --name "$pg" --cpuset-cpus "$cpus" --memory "${KXI_PG_MEM:-768M}" \
		-e POSTGRES_HOST_AUTH_METHOD=trust -v "$dir/pgsock:/var/run/postgresql" -v "$dir/pgdata:/var/lib/postgresql/data" \
		"$image" -c listen_addresses= -c max_wal_size="${KXI_PG_MAX_WAL:-128MB}" >/dev/null
	# The image's first start runs a temporary server for initdb and stops it
	# again; pg_isready can catch that one just before it goes. Wait for the
	# entrypoint's end-of-init line first.
	local i
	for ((i = 0; i < 90; i++)); do
		grep -q 'PostgreSQL init process complete' <<<"$(sudo docker logs "$pg" 2>&1)" &&
			sudo docker exec "$pg" pg_isready -q -U postgres 2>/dev/null && break
		sleep 1
	done
	((i < 90)) || die "PostgreSQL in $pg did not start; see docker logs $pg"
	sudo docker exec "$pg" psql -XAtq -U postgres -c "create role $KXI_NAME login" -c "create database $KXI_NAME owner $KXI_NAME" >/dev/null

	init_instance "$dir" "$KXI_PORT" "$KXI_GRPC_PORT" "127.0.0.1" "host=$dir/pgsock user=$KXI_NAME dbname=$KXI_NAME sslmode=disable"
	first_boot "$dir" "$KXI_PORT" "$dir/install-secrets/master_password"

	log "transient unit $unit (cpus $cpus, memory ${KXI_SERVER_MEM:-1280M})"
	sudo systemd-run -q --unit "$unit" --uid "$(id -u)" --gid "$(id -g)" -p WorkingDirectory="$dir" \
		-p AllowedCPUs="$cpus" -p MemoryMax="${KXI_SERVER_MEM:-1280M}" -p LimitCORE=0 -p KillSignal=SIGTERM -p TimeoutStopSec=30 \
		--setenv=KEYORIX_CONFIG_PATH="$dir/keyorix.yaml" \
		"$SERVER" --passphrase-file="$dir/install-secrets/master_password"
	for ((i = 0; i < 60; i++)); do
		curl -fsS --max-time 2 --cacert "$dir/certs/server.crt" "https://localhost:$KXI_PORT/health" >/dev/null 2>&1 && break
		sleep 1
	done
	((i < 60)) || die "unit $unit not healthy; see journalctl -u $unit"
	log "$unit running on port $KXI_PORT"
}

case $MODE in
host) host_mode ;;
trial) trial_mode ;;
*) die "usage: install.sh host|trial (settings in the environment; see the header)" ;;
esac
