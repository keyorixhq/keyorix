#!/usr/bin/env bash
# Race-detector oracle over the seed corpus of the concurrent fuzz harnesses.
#
# Default mode replays ONLY the seed corpus (no -fuzz) of every listed harness
# under the Go race detector and records pass / race / fail / timeout / skip per
# target. The list is the "run" set of docs/fuzzing/oracle-race-inventory.md.
#
# The race detector needs cgo and a C toolchain. Each package is built ONCE with
# `go test -race -c` and every target of that package then runs from the built
# binary (a plain `go test` per target would re-link the binary each time).
#
# Usage:
#   scripts/fuzz/race-seeds.sh --list                  print "<package> <target>" lines
#   scripts/fuzz/race-seeds.sh --check                 verify every listed target still exists
#   scripts/fuzz/race-seeds.sh                         seed replay of all targets, 60 s cap each
#   scripts/fuzz/race-seeds.sh --only REGEX            only lines of the list matching REGEX
#   scripts/fuzz/race-seeds.sh --cap SECS              per-target wall-clock cap (default 60)
#   scripts/fuzz/race-seeds.sh --out DIR               logs and results.tsv (default .scratch/race-seeds)
#   scripts/fuzz/race-seeds.sh --fuzz FUZZTIME         server mode: real fuzzing under -race instead of
#                                                      seed replay (go test -race -fuzz ... -parallel 2)
#
# Server run (a measurement session, not a laptop): use --fuzz with a fuzztime
# per target and pin the parallelism, for example
#   scripts/fuzz/race-seeds.sh --fuzz 10m --cap 900
# -race slows the target 5-20x and uses 5-10x the memory, so keep -parallel 2
# (the value the script passes) and size the machine for 2 workers per target.
#
# Exit status: 0 = every target PASS or SKIP, 1 = a RACE, FAIL or TIMEOUT.
# Bash 3.2 compatible (macOS /bin/bash); no dependency beyond go and coreutils.
set -u

CAP=60
OUT=".scratch/race-seeds"
ONLY=""
MODE="run"
FUZZTIME=""

TARGETS='
./fuzz/thirdparty/aws FuzzKMS
./fuzz/thirdparty/aws FuzzSecretsManager
./fuzz/thirdparty/aws FuzzSTS
./fuzz/thirdparty/awskms FuzzKMSResponse
./fuzz/thirdparty/awss3 FuzzS3PutObjectResponse
./fuzz/thirdparty/azure FuzzAzureGetSecret
./fuzz/thirdparty/azurekeys FuzzAzureKeysResponse
./fuzz/thirdparty/burnttoml FuzzBurntTOML
./fuzz/thirdparty/gcpkms FuzzGCPKMSResponse
./fuzz/thirdparty/goi18n FuzzGoI18nParseMessageFile
./fuzz/thirdparty/gopsutil FuzzGopsutilProc
./fuzz/thirdparty/gotpm FuzzGoTPMUnmarshal
./fuzz/thirdparty/kinopenapi FuzzOpenAPILoaderNoExternalRead
./fuzz/thirdparty/mongodb FuzzMongoReply
./fuzz/thirdparty/mysql FuzzMySQLHandshake
./fuzz/thirdparty/mysql FuzzMySQLLocalInfile
./fuzz/thirdparty/mysql FuzzMySQLMessageLevel
./fuzz/thirdparty/mysql FuzzMySQLPreparedResponse
./fuzz/thirdparty/mysql FuzzMySQLQueryResponse
./fuzz/thirdparty/mysql FuzzMySQLResponseMixing
./fuzz/thirdparty/oapiruntime FuzzOapiRuntimeDate
./fuzz/thirdparty/oapiruntime FuzzOapiRuntimeDuration
./fuzz/thirdparty/oapiruntime FuzzOapiRuntimeEmail
./fuzz/thirdparty/oapiruntime FuzzOapiRuntimeFile
./fuzz/thirdparty/oauth2sso FuzzOAuth2HostileTokenEndpoint
./fuzz/thirdparty/pgx FuzzPgxCopyResponse
./fuzz/thirdparty/pgx FuzzPgxExtendedResponse
./fuzz/thirdparty/pgx FuzzPgxHandshake
./fuzz/thirdparty/pgx FuzzPgxMessageLevel
./fuzz/thirdparty/pgx FuzzPgxResponseMixing
./fuzz/thirdparty/pgx FuzzPgxSimpleQueryResponse
./fuzz/thirdparty/pgx FuzzPgxSSLNegotiation
./fuzz/thirdparty/pools FuzzGormTxnLinearizable
./fuzz/thirdparty/pools FuzzPgxPoolLinearizable
./fuzz/thirdparty/pools FuzzSQLitePoolLinearizable
./fuzz/thirdparty/redis FuzzRedisHandshake
./fuzz/thirdparty/redis FuzzRedisReply
./fuzz/thirdparty/redis FuzzRESP3BulkDeclared
./fuzz/thirdparty/smtp FuzzSMTPDialogue
./fuzz/thirdparty/spf13pflag FuzzPflagParse
./internal/acmecert FuzzACMECacheDeleteHostile
./internal/audit/siem FuzzSIEMEventJSONForging
./internal/audit/siem FuzzSIEMForwarderHostileEndpoint
./internal/auditverify FuzzAuditChainOpSequence
./internal/connect FuzzAWSSMConnectorResponse
./internal/connect FuzzAzureKVConnectorResponse
./internal/connect FuzzGCPSMConnectorResponse
./internal/connect FuzzTaintVaultRef
./internal/connect FuzzVaultConnectorResponse
./internal/core FuzzAuthBudgetLedger
./internal/core FuzzAuthFallbackLimiterBounded
./internal/core FuzzClockJumpNeverAuthorizesExpired
./internal/core FuzzCompleteSAMLFirstFederationClaimRace
./internal/core FuzzCompleteSSOProvisionAndLinking
./internal/core FuzzCompleteSSOTokenEndpoint
./internal/core FuzzCorePGCanaryLeak
./internal/core FuzzCrossReplicaOps
./internal/core FuzzEnforceScheduleDST
./internal/core FuzzFakeClockExtremes
./internal/core FuzzLastUsedCoalescerSchedule
./internal/core FuzzLoginLockoutModel
./internal/core FuzzScheduleInterleavings
./internal/dynamic FuzzTaintMySQLServerInfile
./internal/encryption FuzzDEKRewrapCrashConsistency
./internal/encryption FuzzDEKSweepCrashConsistency
./internal/encryption FuzzFaultInjectedOperations
./internal/encryption FuzzKEKRotationCrashConsistency
./internal/encryption FuzzProcessCrashRecovery
./internal/encryption FuzzProcessCrashRecoveryPG
./internal/fuzzutil/canary FuzzCLIArgsCanaryLeak
./internal/k8ssync FuzzDoWithBackoffSchedule
./internal/k8ssync FuzzK8sSyncFetcherResource
./internal/k8ssync FuzzKeyorixFetcherHostileServer
./internal/netutil FuzzMySQLScannerChunking
./internal/netutil FuzzRESPScannerChunking
./internal/notary FuzzRFC3161Anchor
./internal/notary FuzzVerifyReceipt
./internal/oidcverify FuzzJWKSCacheHostileRefetch
./internal/oidcverify FuzzOIDCExpirySchedule
./internal/tlsreload FuzzReloaderConcurrentLoad
./server FuzzDiscoverOIDCHostile
./server FuzzHTTP2AbusiveFrames
./server FuzzLicenseGateFile
./server FuzzTLSHandshakeHostileClientHello
./server/authzdiff FuzzAuthzDiff
./server/faultops FuzzIOFaultOperations
./server/grpc FuzzGRPCProtoreflectInvariants
./server/http FuzzConcurrentOpsLinearizable
./server/http FuzzConnectRefScopingGRPC
./server/http FuzzGRPCRESTSecretReadAuthzParity
./server/http FuzzMultiTenantIsolationGRPC
./server/http/handlers FuzzFederatedLoginHandlers
./server/http/handlers FuzzLoginThrottleConcurrency
./server/middleware FuzzAuthCacheDifferential
./server/wirefuzz FuzzWireGRPCFraming
./server/wirefuzz FuzzWireHTTP1
./server/wirefuzz FuzzWireHTTP2
./server/wirefuzz FuzzWireHTTP2TLS
cli:./cmd FuzzCLIHostileServer
cli:./cmd FuzzLicenseInstallPath
cli:./cmd FuzzMachineTokenHostileServer
cli:./cmd FuzzScopeFlagAliases
migrate:./internal/healthscan FuzzParsePolicyHCL
'

# -trimpath in a machine-wide GOFLAGS breaks tests that locate their sources.
GOFLAGS="$(printf '%s' "${GOFLAGS:-}" | sed 's/-trimpath//')"
export GOFLAGS

say() { printf 'race-seeds: %s\n' "$*"; }

while [ $# -gt 0 ]; do
	case "$1" in
	--list) MODE="list" ;;
	--check) MODE="check" ;;
	--cap) CAP="${2:?--cap needs seconds}"; shift ;;
	--out) OUT="${2:?--out needs a directory}"; shift ;;
	--only) ONLY="${2:?--only needs a regex}"; shift ;;
	--fuzz) FUZZTIME="${2:?--fuzz needs a fuzztime}"; shift ;;
	-h | --help) sed -n '2,32p' "$0"; exit 0 ;;
	*) say "unknown argument: $1 (see --help)"; exit 2 ;;
	esac
	shift
done

cd "$(git rev-parse --show-toplevel)" || { say "not inside a git checkout"; exit 2; }

# An entry "<module>:<package>" names a package of a separate Go module
# (cli, migrate); it is built and run with GOWORK=off from that module's directory.
pkgdir() {
	case "$1" in
	*:*) printf '%s/%s' "${1%%:*}" "${1#*:}" | sed 's#/\./#/#' ;;
	*) printf '%s' "$1" ;;
	esac
}

selected() {
	if [ -n "$ONLY" ]; then
		printf '%s\n' "$TARGETS" | grep -E -- "$ONLY" | grep -v '^$'
	else
		printf '%s\n' "$TARGETS" | grep -v '^$'
	fi
}

if [ "$MODE" = "list" ]; then
	selected
	exit 0
fi

if [ "$MODE" = "check" ]; then
	bad=0
	n=0
	while read -r pkg target; do
		[ -n "$pkg" ] || continue
		n=$((n + 1))
		if ! grep -q -E "^func ${target}\(" "$(pkgdir "$pkg")"/*_test.go 2>/dev/null; then
			say "MISSING ${target} in ${pkg}"
			bad=$((bad + 1))
		fi
	done <<EOT
$(selected)
EOT
	say "check: ${n} listed, ${bad} missing"
	[ "$bad" -eq 0 ]
	exit $?
fi

if ! command -v go >/dev/null 2>&1; then
	say "go not found on PATH"
	exit 2
fi
mkdir -p "$OUT/bin" || { say "cannot create $OUT"; exit 2; }
OUT="$(cd "$OUT" && pwd)"
RES="$OUT/results.tsv"
: >"$RES"
say "start: cap=${CAP}s mode=${FUZZTIME:+fuzz ${FUZZTIME}}${FUZZTIME:-seed-replay} out=${OUT}"

# build_race <entry> <out>: race-enabled test binary for one package.
build_race() {
	case "$1" in
	*:*) GOWORK=off CGO_ENABLED=1 go -C "${1%%:*}" test -race -c -o "$2" "${1#*:}" ;;
	*) CGO_ENABLED=1 go test -race -c -o "$2" "$1" ;;
	esac
}

# fuzz_race <entry> <target>: real fuzzing under -race with two workers.
fuzz_race() {
	case "$1" in
	*:*) GOWORK=off CGO_ENABLED=1 go -C "${1%%:*}" test -race -run='^$' -fuzz="^$2\$" -parallel=2 \
		-fuzztime="$FUZZTIME" -timeout="${CAP}s" "${1#*:}" ;;
	*) CGO_ENABLED=1 go test -race -run='^$' -fuzz="^$2\$" -parallel=2 \
		-fuzztime="$FUZZTIME" -timeout="${CAP}s" "$1" ;;
	esac
}

rc=0
prev=""
bin=""
total=0
while read -r pkg target; do
	[ -n "$pkg" ] || continue
	total=$((total + 1))
	if [ -z "$FUZZTIME" ] && [ "$pkg" != "$prev" ]; then
		prev="$pkg"
		bin="$OUT/bin/$(printf '%s' "$pkg" | tr '/.' '__').test"
		t0=$SECONDS
		say "build ${pkg} (-race)"
		if ! build_race "$pkg" "$bin" >"$OUT/build.log" 2>&1; then
			say "BUILD-FAIL ${pkg}: $(tail -n 3 "$OUT/build.log" | tr '\n' ' ')"
			bin=""
		else
			say "built ${pkg} in $((SECONDS - t0))s"
		fi
	fi
	log="$OUT/$(printf '%s' "${pkg}_${target}" | tr '/.' '__').log"
	t0=$SECONDS
	if [ -n "$FUZZTIME" ]; then
		fuzz_race "$pkg" "$target" >"$log" 2>&1
		code=$?
	elif [ -z "$bin" ]; then
		echo "build failed for ${pkg}" >"$log"
		code=125
	else
		(cd "$(pkgdir "$pkg")" && "$bin" -test.run="^${target}\$" -test.count=1 -test.parallel=2 \
			-test.timeout="${CAP}s" -test.v) >"$log" 2>&1
		code=$?
	fi
	secs=$((SECONDS - t0))
	if grep -q 'WARNING: DATA RACE' "$log"; then
		status="RACE"
	elif [ "$code" -eq 125 ]; then
		status="BUILD-FAIL"
	elif grep -q -E 'panic: test timed out|test timed out after' "$log"; then
		status="TIMEOUT"
	elif [ "$code" -ne 0 ]; then
		status="FAIL"
	elif grep -q -E '^(--- PASS|ok )' "$log"; then
		status="PASS"
	elif grep -q -E '^[[:space:]]*--- SKIP|no tests to run' "$log"; then
		status="SKIP"
	else
		status="PASS"
	fi
	if [ "$status" != "PASS" ] && [ "$status" != "SKIP" ]; then
		rc=1
	fi
	printf '%s\t%s\t%s\t%s\t%s\n' "$pkg" "$target" "$status" "$secs" "$log" >>"$RES"
	say "${status} ${pkg} ${target} (${secs}s)"
done <<EOT
$(selected)
EOT

say "summary of ${total} targets (${RES}):"
cut -f3 "$RES" | sort | uniq -c | sed 's/^/race-seeds:   /'
if [ "$rc" -eq 0 ]; then
	say "OK: no race, failure or timeout"
else
	say "NOT OK: see RACE/FAIL/TIMEOUT rows in ${RES}"
fi
exit "$rc"
