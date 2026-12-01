#!/bin/sh
# pg-local.sh: a throwaway PostgreSQL with TLS for the air-gap proof, run INSIDE the proof
# namespace from the unpacked PostgreSQL .deb files that prepare-connected.sh --with-postgres
# carried over (no package is installed on the host, no Docker, no network).
#
#   ns.sh exec sh pg-local.sh PGROOT WORKDIR up      # initdb, TLS certs, start, create role+database
#   ns.sh exec sh pg-local.sh PGROOT WORKDIR down
#
# PGROOT is the directory the .deb files were unpacked into (usr/lib/postgresql/17/bin inside).
# WORKDIR gets pgdata/, pgtls/ (ca.pem, server cert, per postgres-single-binary.md) and
# pg_password (mode 0600; copy it to the install's secrets/db_password). PostgreSQL listens on
# 127.0.0.1:5432 only. Role and database are both "keyorix".
set -eu
PGROOT=$1
W=$2
cmd=$3
export LD_LIBRARY_PATH="$PGROOT/usr/lib/x86_64-linux-gnu"
BIN="$PGROOT/usr/lib/postgresql/17/bin"
case "$cmd" in
up)
	umask 077
	mkdir -p "$W/pgtls" "$W/pgsock"
	cd "$W/pgtls"
	# the throwaway CA and server certificate of docs/operations/postgres-single-binary.md
	openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=test CA" 2>/dev/null
	openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=localhost" 2>/dev/null
	printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' >san.ext
	openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.crt -days 2 -extfile san.ext 2>/dev/null
	chmod 644 ca.pem server.crt
	cd "$W"
	openssl rand -hex 16 >pg_password
	"$BIN/initdb" -D "$W/pgdata" -U keyorix --auth=scram-sha-256 --pwfile="$W/pg_password" >"$W/initdb.log" 2>&1
	"$BIN/pg_ctl" -D "$W/pgdata" -l "$W/postgres.log" -w \
		-o "-c listen_addresses=127.0.0.1 -c port=5432 -c unix_socket_directories=$W/pgsock -c ssl=on -c ssl_cert_file=$W/pgtls/server.crt -c ssl_key_file=$W/pgtls/server.key" start
	PGPASSWORD=$(cat "$W/pg_password") "$BIN/createdb" -h 127.0.0.1 -U keyorix keyorix_install
	echo "postgres up on 127.0.0.1:5432 (TLS), database keyorix_install, role keyorix; CA $W/pgtls/ca.pem; password file $W/pg_password"
	;;
down)
	"$BIN/pg_ctl" -D "$W/pgdata" -m fast -w stop
	;;
*)
	echo "usage: pg-local.sh PGROOT WORKDIR up|down" >&2
	exit 2
	;;
esac
