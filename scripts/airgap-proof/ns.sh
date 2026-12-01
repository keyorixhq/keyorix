#!/usr/bin/env bash
# ns.sh: an isolated network namespace with only loopback, for the air-gap proof
# (docs/operations/airgap-proof.md). Needs no root and touches no firewall rule, route or
# interface of the host: it uses an unprivileged user+network+mount namespace (`unshare -Urnm`; the mount
# part only hides the host's resolver, see `up`).
#
#   ns.sh up                start the namespace (net + mount): loopback up, tcpdump on lo, counters baseline
#   ns.sh prove             DNS, ping and curl to an external host must all FAIL inside it
#   ns.sh exec CMD...       run CMD inside as the calling user (uid mapped unchanged), logged
#   ns.sh rexec CMD...      run CMD inside as namespace root (ip, tcpdump, ss -p)
#   ns.sh counters [LABEL]  print the dial-out witnesses (see below)
#   ns.sh down              stop the namespace and its capture
#
# Dial-out witnesses (a dial attempt is a finding):
#   1. Ip/Ip6 OutNoRoutes in the namespace's own /proc/net/snmp and snmp6: a connect() or
#      sendto() to a non-loopback address finds no route and increments it. `prove` shows it
#      moves when we deliberately dial out, so a flat counter during a run means something.
#   2. lo.pcap: every packet on loopback. A lookup via a resolver on loopback, or anything
#      aimed at a non-loopback address that somehow got a route, shows up here.
#   3. ss -tunap: the sockets that exist.
# Env: AIRGAP_W (work dir, default ~/work/AIRGAP-INSTALL-PROOF-1), AIRGAP_NS_TTL (seconds the
# namespace may live, default 14400; it ends by itself so a lost session leaves nothing).
set -euo pipefail

W=${AIRGAP_W:-$HOME/work/AIRGAP-INSTALL-PROOF-1}
D=$W/ns
PIDF=$D/ns.pid
TRANSCRIPT=$W/transcript.txt
TTL=${AIRGAP_NS_TTL:-14400}

log() { printf '%s ns.sh: %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$D/ns.log" >&2; }
pid() { [ -s "$PIDF" ] || { echo "ns.sh: namespace is not up (run: ns.sh up)" >&2; exit 3; }; cat "$PIDF"; }

enter_root() { nsenter -t "$(pid)" -U -n -m --preserve-credentials -- "$@"; }
enter_user() {
	nsenter -t "$(pid)" -U -n -m --preserve-credentials -- \
		unshare -U --map-user="$(id -u)" --map-group="$(id -g)" -- "$@"
}

cmd_up() {
	mkdir -p "$D"
	if [ -s "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; then
		log "namespace already up (holder pid $(cat "$PIDF")); not starting another"
		return 0
	fi
	: >"$D/ns.log"
	rm -f "$D/lo.pcap"
	# The holder is the namespace: it brings lo up, starts the capture, writes its pid, and
	# sleeps for the TTL. Its only privilege is inside its own user namespace.
	# The mount namespace hides systemd-resolved: its unix socket is a file, not a network
	# object, so without this `getent hosts github.com` is answered by the HOST's resolver
	# through nss-resolve and a DNS lookup "works" from inside the isolated namespace.
	setsid nohup unshare -Urnm bash -c '
		echo $$ >"$1"
		mount -t tmpfs tmpfs /run/systemd/resolve
		printf "nameserver 127.0.0.53\noptions edns0 trust-ad\n" >/run/systemd/resolve/stub-resolv.conf
		sed "s/^hosts:.*/hosts: files myhostname dns/" /etc/nsswitch.conf >"$1.nss"
		mount --bind "$1.nss" /etc/nsswitch.conf
		ip link set lo up
		tcpdump -Z root -i lo -n -U -w "$2" >/dev/null 2>"$3" &
		tp=$!
		sleep "$4" &
		sp=$!
		trap "kill $tp $sp" TERM EXIT
		wait $sp
	' _ "$PIDF" "$D/lo.pcap" "$D/tcpdump.err" "$TTL" >/dev/null 2>"$D/holder.err" &
	for _ in $(seq 1 50); do [ -s "$PIDF" ] && break; sleep 0.1; done
	[ -s "$PIDF" ] || { echo "ns.sh: namespace did not start; see $D/holder.err" >&2; cat "$D/holder.err" >&2; exit 4; }
	sleep 1
	log "namespace up: holder pid $(cat "$PIDF"), ttl ${TTL}s, interfaces: $(enter_root ip -br link | tr '\n' ';')"
	log "routes: [$(enter_root ip route show | tr '\n' ';')] v6: [$(enter_root ip -6 route show | tr '\n' ';')]"
	cmd_counters baseline
}

cmd_counters() {
	local label=${1:-now}
	sleep 1 # let tcpdump flush what it has seen
	echo "--- counters ($label) $(date -u +%FT%TZ)"
	enter_root sh -c '
		awk "/^Ip: /{ if(!h){split(\$0,k,\" \");h=1} else {for(i=2;i<=NF;i++) if(k[i]==\"OutNoRoutes\") print \"Ip.OutNoRoutes\", \$i} }" /proc/net/snmp
		awk "/^Ip6OutNoRoutes/{print \"Ip6.OutNoRoutes\", \$2}" /proc/net/snmp6
		echo "sockets:"; ss -tunap 2>/dev/null | sed 1d
	'
	echo "lo.pcap packets: $(tcpdump -nr "$D/lo.pcap" 2>/dev/null | wc -l)"
	echo "lo.pcap packets not loopback-to-loopback: $(tcpdump -nr "$D/lo.pcap" 'not (src net 127.0.0.0/8 and dst net 127.0.0.0/8) and not (ip6 and src host ::1 and dst host ::1)' 2>/dev/null | wc -l)"
	echo "lo.pcap packets to/from port 53 (DNS): $(tcpdump -nr "$D/lo.pcap" 'port 53 or port 5353 or port 123' 2>/dev/null | wc -l)"
	echo "lo.pcap last DNS packet at: $(tcpdump -nr "$D/lo.pcap" 'port 53 or port 5353 or port 123' 2>/dev/null | tail -n 1 | cut -d' ' -f1) (UTC time of day; compare with the run start)"
}

cmd_prove() {
	echo "=== isolation proof $(date -u +%FT%TZ)"
	cmd_counters before-dialing
	local fail=0
	probe() { # name, command...
		local name=$1
		shift
		if enter_root "$@" >"$D/probe.out" 2>&1; then
			echo "PROBE $name: SUCCEEDED (isolation BROKEN)"; fail=1
		else
			echo "PROBE $name: failed as required (exit $?): $(head -c 160 "$D/probe.out" | tr '\n' ' ')"
		fi
	}
	probe "dns getent hosts github.com" getent hosts github.com
	probe "dns getent hosts one.one.one.one" getent hosts one.one.one.one
	probe "ping -c1 -W2 1.1.1.1" ping -c1 -W2 1.1.1.1
	probe "ping -c1 -W2 8.8.8.8" ping -c1 -W2 8.8.8.8
	probe "curl https://github.com" curl -sS -m 8 -o /dev/null https://github.com
	probe "curl http://1.1.1.1" curl -sS -m 8 -o /dev/null http://1.1.1.1
	probe "curl -6 http://[2606:4700:4700::1111]" curl -6 -sS -m 8 -o /dev/null 'http://[2606:4700:4700::1111]/'
	cmd_counters after-dialing
	echo "(the Ip.OutNoRoutes line must be HIGHER than before-dialing: it is the witness used during the proof run)"
	[ "$fail" = 0 ] || { echo "ISOLATION PROOF FAILED"; return 1; }
	echo "ISOLATION PROOF OK: every external probe failed"
}

cmd_exec() {
	[ $# -gt 0 ] || { echo "usage: ns.sh exec CMD..." >&2; exit 2; }
	{ printf '\n$ %s    [%s, in netns, uid %s]\n' "$*" "$(date -u +%FT%TZ)" "$(id -u)"; } | tee -a "$TRANSCRIPT"
	local rc=0
	set +e
	enter_user "$@" 2>&1 | tee -a "$TRANSCRIPT"
	rc=${PIPESTATUS[0]}
	set -e
	printf '[exit %s]\n' "$rc" | tee -a "$TRANSCRIPT"
	return "$rc"
}

cmd_rexec() { enter_root "$@"; }

cmd_down() {
	if [ -s "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; then
		cmd_counters final || true
		kill "$(cat "$PIDF")" 2>/dev/null || true
		log "namespace holder $(cat "$PIDF") stopped; capture closed"
	else
		log "namespace is not running; nothing to stop"
	fi
	rm -f "$PIDF"
}

case "${1:-}" in
up) cmd_up ;;
prove) cmd_prove ;;
exec) shift; cmd_exec "$@" ;;
rexec) shift; cmd_rexec "$@" ;;
counters) shift; cmd_counters "$@" ;;
down) cmd_down ;;
*) sed -n '2,24p' "$0"; exit 2 ;;
esac
