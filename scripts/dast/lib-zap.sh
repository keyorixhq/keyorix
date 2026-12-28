#!/usr/bin/env bash
# lib-zap.sh — memory and wall-clock limits for one ZAP pass. Source this after
# .env, then run each ZAP container through zap_pass instead of `docker run`.
#
# Heap: the ZAP launcher (zap.sh) sizes the JVM heap at a quarter of the memory
# it sees, and inside a container it sees the HOST's memory, not the guest's.
# -Xmx passed through zap-*-scan.py's -z argument fixes the heap instead (the
# 2.17.0 launcher picks -Xmx out of its arguments). The container gets a hard
# limit a little above the heap for the JVM's own overhead and the Python
# wrapper, with no swap on top, so a runaway pass is OOM-killed inside its
# container instead of pushing the whole guest into swap.
#
# Time: a pass that normally takes about an hour once hung for six and held the
# scan lock all that time. Each pass gets ZAP_PASS_TIMEOUT; when it expires the
# named container is killed and the pass reports a failure.
#
# All three can be overridden in .env or the environment (see docs/DAST.md
# "ZAP memory and time limits").
ZAP_HEAP="${ZAP_HEAP:-3g}"                  # JVM -Xmx, passed with -z
ZAP_MEMORY="${ZAP_MEMORY:-4g}"              # docker run --memory (and --memory-swap: no swap)
ZAP_PASS_TIMEOUT="${ZAP_PASS_TIMEOUT:-3h}"  # wall clock per pass, timeout(1) syntax

# zap_pass <name> <docker run args...>: run one ZAP container named <name> with
# the memory limit, killed after ZAP_PASS_TIMEOUT. Returns 0 when ZAP finished
# (whatever its findings: callers pass -I and ignore ZAP's own exit code, as
# before), 124 when the pass timed out, 137 when the container was OOM-killed.
zap_pass() {
    local name="$1" rc=0
    shift
    timeout --kill-after=60 "$ZAP_PASS_TIMEOUT" \
        docker run --rm --name "$name" --memory "$ZAP_MEMORY" --memory-swap "$ZAP_MEMORY" "$@" || rc=$?
    case "$rc" in
        124 | 137)
            # timeout(1) kills only the docker CLI; the container keeps running
            # (and --rm never fires) unless it is killed by name.
            docker kill "$name" >/dev/null 2>&1 || true
            [ "$rc" = 124 ] && return 124
            # 137 is SIGKILL: the kernel OOM killer inside --memory, or the
            # --kill-after escalation of a pass that ignored SIGTERM.
            return 137
            ;;
    esac
    return 0
}

# zap_pass_failed <label> <rc>: DAST-ALERT for a pass that did not finish.
# Needs lib-alert.sh.
zap_pass_failed() {
    local label="$1" rc="$2"
    if [ "$rc" = 124 ]; then
        dast_alert "ZAP $label pass hit its wall-clock limit ($ZAP_PASS_TIMEOUT) and was killed; no report from this pass"
    else
        dast_alert "ZAP $label pass was killed (exit $rc: out of memory at --memory $ZAP_MEMORY with -Xmx$ZAP_HEAP, or did not stop after the timeout); no report from this pass"
    fi
}
