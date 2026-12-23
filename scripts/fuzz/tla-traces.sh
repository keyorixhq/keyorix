#!/usr/bin/env bash
# tla-traces.sh — export the abstract trace set of the owed-audit TLA+ model
# (docs/formal/owed-audit) that TestTLAConformance replays on the real code.
# See docs/fuzzing/tla-conformance.md.
#
#   scripts/fuzz/tla-traces.sh            regenerate internal/core/testdata/tla-owed-audit/traces.json
#   scripts/fuzz/tla-traces.sh --check    regenerate into .scratch/ and fail if it differs from the committed file
#
# For each configuration below it runs TLC (one worker, complete state space) with a
# state-graph dump, then scripts/fuzz/tla-traces.py picks, from that graph, one
# shortest path for every pair of consecutive actions plus a fixed-seed set of random
# walks. Needs Java 11+ (JAVA overrides the binary) and python3. The TLC jar is the one
# docs/formal/owed-audit/run-tlc.sh pins (fetched into .scratch/tlc/, SHA-256 checked;
# TLA2TOOLS_JAR uses a local copy). Not run by CI: the committed trace set is.
set -euo pipefail

TLA_VERSION="v1.7.4"
TLA_SHA256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
TLA_URL="https://github.com/tlaplus/tlaplus/releases/download/${TLA_VERSION}/tla2tools.jar"
CONFIGS=(small pendingfault_fixed)

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
model="${root}/docs/formal/owed-audit"
work="${root}/.scratch/tlc"
out="${root}/internal/core/testdata/tla-owed-audit/traces.json"
java_bin="${JAVA:-java}"
jar="${TLA2TOOLS_JAR:-${work}/tla2tools-${TLA_VERSION}.jar}"

say() { printf 'tla-traces: %s\n' "$*" >&2; }

check=0
case "${1:-}" in
--check) check=1 ;;
"") ;;
*)
	say "unknown argument '$1' (use --check or nothing)"
	exit 2
	;;
esac

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

mkdir -p "${work}"
if [[ ! -f "${jar}" ]]; then
	say "fetching TLA+ tools ${TLA_VERSION} from ${TLA_URL}"
	curl -fsSL -o "${jar}.part" "${TLA_URL}"
	mv "${jar}.part" "${jar}"
fi
if [[ -z "${TLA2TOOLS_JAR:-}" && "$(sha256 "${jar}")" != "${TLA_SHA256}" ]]; then
	say "ERROR: ${jar} does not have the pinned SHA-256 ${TLA_SHA256}; delete it and re-run"
	exit 1
fi
if ! "${java_bin}" -version >/dev/null 2>&1; then
	say "ERROR: no working Java runtime ('${java_bin} -version' failed); install a JDK 11+ or set JAVA"
	exit 1
fi

dumps=()
for cfg in "${CONFIGS[@]}"; do
	dot="${work}/${cfg}.dot"
	say "TLC ${cfg}.cfg: complete state space with a state-graph dump (about 10 s)"
	rm -f "${dot}"
	if ! (cd "${model}" && "${java_bin}" -Xmx3g -XX:+UseParallelGC -Djava.io.tmpdir="${work}" \
		-cp "${jar}" tlc2.TLC -workers 1 -fp 0 -cleanup -metadir "${work}/states-${cfg}" \
		-dump dot,actionlabels "${dot}" -config "${cfg}.cfg" MCOwedAudit.tla) >"${work}/${cfg}.out" 2>&1; then
		say "ERROR: TLC failed on ${cfg}.cfg; its output is in ${work}/${cfg}.out"
		exit 1
	fi
	if ! grep -q "Model checking completed. No error has been found." "${work}/${cfg}.out"; then
		say "ERROR: ${cfg}.cfg no longer passes; see ${work}/${cfg}.out"
		exit 1
	fi
	say "TLC ${cfg}.cfg: $(grep -oE '[0-9]+ distinct states found' "${work}/${cfg}.out" | tail -1)"
	dumps+=("${cfg}=${dot}")
done

tlc_version="$(grep -oE 'TLC2 Version [0-9.]+' "${work}/${CONFIGS[0]}.out" | head -1 || true)"

target="${out}"
[[ "${check}" -eq 1 ]] && target="${work}/traces.json"
mkdir -p "$(dirname "${target}")"
say "extracting traces into ${target}"
python3 -I "${root}/scripts/fuzz/tla-traces.py" "--tlc=${tlc_version:-unknown}" "--tla2tools=${TLA_VERSION}" \
	"--model=docs/formal/owed-audit/MCOwedAudit.tla" "--configs=${CONFIGS[*]}" "${dumps[@]}" >"${target}"
say "wrote $(wc -c <"${target}" | tr -d ' ') bytes"
if [[ "${check}" -eq 1 ]]; then
	if ! cmp -s "${target}" "${out}"; then
		say "MISMATCH: ${out} is not what the model generates now; run scripts/fuzz/tla-traces.sh and commit the result"
		exit 1
	fi
	say "ok: the committed trace set matches the model"
fi
