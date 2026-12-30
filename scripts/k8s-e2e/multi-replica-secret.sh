#!/usr/bin/env bash
# scripts/k8s-e2e/multi-replica-secret.sh -- two server replicas in the Helm
# chart's Secret mode in a real kind cluster (HA-SECRET-KEYS-1,
# docs/multi-replica-keys.md "Secret mode").
#
# MANUAL target (needs Docker + kind; run it on the e2e VM).
#
# Flow:
#   0. Preflight; build the server binary (`admin encryption key-secret generate`
#      runs from here, as an operator would) and the CLI.
#   1. kind cluster (one node); server + web images built from this checkout.
#   2. First install: the auth Secret from 0600 files (--from-file, never on argv),
#      the key Secret from `admin encryption key-secret generate` (immutable), then
#      helm install with server.replicas=2 in Secret mode. Expected: both Ready, no
#      keys PVC, key_dir_lock: database, the key directory read-only in the pod, and
#      the database's dek.epoch equal to the Secret's keyorix.io/dek-fingerprint.
#   3. Bootstrap admin + MFA; a secret written through pod 1 reads back through pod 2.
#   4. DEK rotation in Secret mode: scale to 0, start a maintenance pod in the
#      release namespace (release server image, the auth Secret, a PVC workspace),
#      unpack the live Secret into it, `admin encryption rotate --confirm` there
#      against the release's PostgreSQL Service, `key-secret export` as a NEW Secret.
#      Not from the host: the chart's PostgreSQL NetworkPolicy drops a NodePort,
#      and `kubectl port-forward` ends the whole forward when PostgreSQL resets
#      the admin command's first TLS connection at close (#5994).
#      A pod started on the OLD Secret must be refused (DEK epoch); helm upgrade
#      to the new Secret brings both replicas back, the secret written before the
#      rotation reads, and one written after it reads through the other replica.
#      KEYORIX_KMRS_REDPROOF_SKIP_ROTATE=1 skips the rotate command: the run must
#      then fail at the fingerprint check (red proof).
#   5. Rolling restart: both Ready, the secret still reads.
#   6. Scale to 0; in the maintenance pod `admin audit export-checkpoint-key` +
#      `admin verify-audit` against the release's database: VALID.
#   7. Cleanup: namespace, work dir (it holds key material), the cluster unless
#      KEYORIX_KMRS_KEEP_CLUSTER=1.
#
# Key material (manifests, workspace) stays in a 0700 work dir and is never
# printed: only fingerprints, file names and counts.
# Names carry the session tag (cluster ha-secret-keys-1-kmrs, namespace kmrs) so
# the script never touches another session's resources on a shared VM.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CLUSTER_NAME="${KEYORIX_KMRS_CLUSTER:-ha-secret-keys-1-kmrs}"
KEEP_CLUSTER="${KEYORIX_KMRS_KEEP_CLUSTER:-0}"
IMAGE_TAG="${KEYORIX_KMRS_IMAGE_TAG:-kmrs}"
NS="kmrs"
REL="kmrs"
DEPLOY="${REL}-keyorix-server"
WORK_DIR="$(mktemp -d)"
WRITER_PID=""
chmod 700 "$WORK_DIR"
PORT_FORWARD_PIDS=()

fail() { echo "" >&2; echo "MULTI-REPLICA SECRET-MODE E2E FAILED: $1" >&2; exit 1; }
log() { echo "==> $1"; }

cleanup() {
    log "Cleaning up"
    if [ -n "${WRITER_PID:-}" ]; then
        pkill -P "$WRITER_PID" >/dev/null 2>&1 || true # the writer's current kubectl port-forward
        kill "$WRITER_PID" >/dev/null 2>&1 || true
    fi
    for pid in "${PORT_FORWARD_PIDS[@]:-}"; do
        [ -n "$pid" ] && kill "$pid" >/dev/null 2>&1 || true
    done
    kubectl delete namespace "$NS" --wait=true --ignore-not-found >/dev/null 2>&1 || true
    rm -rf "$WORK_DIR"
    if [ "$KEEP_CLUSTER" != "1" ]; then
        kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

# --- 0. preflight ---
for bin in docker kind helm kubectl go; do
    command -v "$bin" >/dev/null 2>&1 || fail "$bin is required and not on PATH"
done
docker info >/dev/null 2>&1 || fail "Docker daemon not reachable"

log "Building the server binary and the CLI"
SERVER_BIN="${KEYORIX_KMRS_SERVER_BIN:-$WORK_DIR/keyorix-server}"
[ -n "${KEYORIX_KMRS_SERVER_BIN:-}" ] || (cd "$REPO_ROOT" && go build -o "$SERVER_BIN" ./server)
CLI_BIN="${KEYORIX_KMRS_CLI_BIN:-$WORK_DIR/keyorix}"
[ -n "${KEYORIX_KMRS_CLI_BIN:-}" ] || (cd "$REPO_ROOT/cli" && GOWORK=off go build -o "$CLI_BIN" .)
CLI_HOME="$WORK_DIR/cli-home"
mkdir -p "$CLI_HOME"
kx() { HOME="$CLI_HOME" KEYORIX_CA_FILE="$WORK_DIR/server-ca.pem" "$CLI_BIN" "$@"; }
totp() { (cd "$REPO_ROOT" && GOWORK=off go run scripts/totpgen/main.go "$@"); }

# Credentials as 0600 files only: they reach Kubernetes through --from-file.
ADMIN_PASSWORD='Kmrs-Replicas-Passw0rd!'
(
    umask 077
    printf '%s' 'kmrs-master-password-0123456789' >"$WORK_DIR/master-password"
    printf '%s' 'kmrs-db-password' >"$WORK_DIR/db-password"
    printf '%s' "$ADMIN_PASSWORD" >"$WORK_DIR/admin-password"
    head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$WORK_DIR/bootstrap-token"
)

# --- 1. cluster, images ---
if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME"; then
    log "Creating kind cluster $CLUSTER_NAME"
    kind create cluster --name "$CLUSTER_NAME" --wait 120s
fi
kubectl config use-context "kind-${CLUSTER_NAME}" >/dev/null
if [ "${KEYORIX_KMRS_PREBUILT:-0}" = "1" ]; then
    # Images built beforehand under this tag (a disk- or CPU-starved host); the server image must come from this checkout.
    log "Using prebuilt images (:$IMAGE_TAG)"
    docker image inspect "keyorix-server:${IMAGE_TAG}" "keyorix-web:${IMAGE_TAG}" >/dev/null 2>&1 \
        || fail "KEYORIX_KMRS_PREBUILT=1 but keyorix-server:${IMAGE_TAG} or keyorix-web:${IMAGE_TAG} does not exist"
else
    log "Building images (:$IMAGE_TAG)"
    docker build -q -t "keyorix-server:${IMAGE_TAG}" -f "$REPO_ROOT/server/Dockerfile" "$REPO_ROOT" >/dev/null
    docker build -q -t "keyorix-web:${IMAGE_TAG}" -f "$REPO_ROOT/web/Dockerfile" "$REPO_ROOT/web" >/dev/null
fi
kind load docker-image "keyorix-server:${IMAGE_TAG}" "keyorix-web:${IMAGE_TAG}" --name "$CLUSTER_NAME" >/dev/null

server_pods() {
    kubectl -n "$NS" get pods -l app.kubernetes.io/component=server --field-selector=status.phase!=Failed \
        -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'
}
ready_count() {
    kubectl -n "$NS" get pods -l app.kubernetes.io/component=server \
        -o jsonpath='{range .items[*]}{.status.containerStatuses[0].ready}{"\n"}{end}' | grep -c '^true$' || true
}
wait_ready_2() { # wait_ready_2 <label>: helm --wait returns at maxUnavailable (1 of 2), so poll for both
    local _
    for _ in $(seq 1 60); do
        [ "$(ready_count)" = "2" ] && return 0
        sleep 3
    done
    kubectl -n "$NS" get pods -o wide >&2 || true
    fail "$1: expected 2 Ready replicas, got $(ready_count)"
}
port_forward() {
    # port_forward <target> <local>:<remote>; registers the PID for cleanup.
    kubectl -n "$NS" port-forward "$1" "$2" >/dev/null 2>&1 &
    PORT_FORWARD_PIDS+=("$!")
    for _ in $(seq 1 30); do
        (exec 3<>"/dev/tcp/127.0.0.1/${2%%:*}") 2>/dev/null && exec 3>&- && return 0
        sleep 1
    done
    fail "port-forward $1 never became reachable"
}
stop_port_forwards() {
    for pid in "${PORT_FORWARD_PIDS[@]:-}"; do
        [ -n "$pid" ] && kill "$pid" >/dev/null 2>&1 || true
    done
    PORT_FORWARD_PIDS=()
}
annotation_fp() { # annotation_fp <manifest file>
    sed -n 's/^    keyorix.io\/dek-fingerprint: "\([0-9a-f]*\)"$/\1/p' "$1"
}
db_epoch() {
    kubectl -n "$NS" exec "deploy/${REL}-keyorix-postgresql" -- \
        psql -U keyorix -d keyorix -tAc "SELECT value FROM system_metadata WHERE key = 'dek.epoch'" | tr -d '[:space:]'
}
scale_to_zero() {
    kubectl -n "$NS" scale "deploy/$DEPLOY" --replicas=0 >/dev/null
    kubectl -n "$NS" wait --for=delete pod -l app.kubernetes.io/component=server --timeout 180s >/dev/null 2>&1 || true
    [ -z "$(server_pods)" ] || fail "server pods still present after scaling to 0"
}

# Maintenance pod (#5994): the admin commands that need every replica stopped (rotate,
# export-checkpoint-key, verify-audit) run INSIDE the cluster, in a pod with the
# release's server image, the release's auth Secret and a workspace on a PVC (a host
# command through `kubectl port-forward` loses the forward after its first TLS
# connection closes). The chart's PostgreSQL NetworkPolicy admits only pods labelled as this release's server,
# so the pod carries those labels; it exists only while the Deployment is at 0 and is
# deleted before any replica starts (with no replica Ready it backs no Service
# endpoint). The database settings are the chart's own: the Service name, ssl_mode
# require. Key material enters through `kubectl exec -i` stdin and leaves through
# stdout into the 0700 work dir; it is never on argv and never printed.
MAINT="${REL}-maint"
WS_PVC="${REL}-rotation-ws"
maint_up() {
    kubectl -n "$NS" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: $WS_PVC
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 64Mi
---
apiVersion: v1
kind: Pod
metadata:
  name: $MAINT
  labels:
    app.kubernetes.io/instance: $REL
    app.kubernetes.io/component: server
    keyorix.io/role: maintenance
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 1001
    runAsGroup: 1001
    fsGroup: 1001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: admin
      image: keyorix-server:${IMAGE_TAG}
      imagePullPolicy: IfNotPresent
      command: ["sleep", "3600"]
      workingDir: /ws
      env:
        - name: HOME
          value: /ws
        - name: KEYORIX_DB_PASSWORD_FILE
          value: /run/secrets/keyorix/db-password
        # Not --passphrase-file: it refuses a symlink and a 0440 file, and a Secret
        # volume is both. The *_FILE variables accept that layout, as in the chart.
        - name: KEYORIX_MASTER_PASSWORD_FILE
          value: /run/secrets/keyorix/master-password
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      volumeMounts:
        - name: ws
          mountPath: /ws
        - name: auth
          mountPath: /run/secrets/keyorix
          readOnly: true
        - name: tmp
          mountPath: /tmp
  volumes:
    - name: ws
      persistentVolumeClaim:
        claimName: $WS_PVC
    - name: auth
      secret:
        secretName: kmrs-auth
        defaultMode: 0440
        items:
          - key: KEYORIX_MASTER_PASSWORD
            path: master-password
          - key: KEYORIX_DB_PASSWORD
            path: db-password
    - name: tmp
      emptyDir:
        sizeLimit: 16Mi
EOF
    kubectl -n "$NS" wait --for=condition=Ready "pod/$MAINT" --timeout 180s >/dev/null \
        || { kubectl -n "$NS" describe pod "$MAINT" | tail -15 >&2; fail "the maintenance pod did not start"; }
}
# ws_config: the workspace config, written into /ws/ws after the unpack (unpack wants an
# empty directory). Relative key paths resolve against the config file's directory, so it
# must sit beside the key files; the release's database; key_dir_lock: database.
ws_config() {
    mexec sh -c 'umask 077 && cat >/ws/ws/keyorix.yaml' <<EOF
environment: production
storage:
  type: postgres
  database:
    host: ${REL}-keyorix-postgresql
    port: "5432"
    name: keyorix
    user: keyorix
    ssl_mode: require
  encryption:
    enabled: true
    dek_path: data.key
    salt_path: kek.salt
    key_dir_lock: database
EOF
}
maint_down() {
    kubectl -n "$NS" delete pod "$MAINT" --wait=true --ignore-not-found >/dev/null
}
mexec() { kubectl -n "$NS" exec -i "$MAINT" -c admin -- "$@"; }
# madmin <args>: keyorix-server admin <args> in the workspace /ws/ws, against the release's database.
madmin() { mexec sh -c 'cd /ws/ws && exec /app/keyorix-server admin "$@" --config keyorix.yaml' admin "$@"; }

# --- 2. first install ---
log "First install: auth Secret, key Secret (key-secret generate), helm install (2 replicas, Secret mode)"
kubectl delete namespace "$NS" --wait=true --ignore-not-found >/dev/null 2>&1 || true
kubectl create namespace "$NS" >/dev/null
kubectl -n "$NS" create secret generic kmrs-auth \
    --from-file=KEYORIX_MASTER_PASSWORD="$WORK_DIR/master-password" \
    --from-file=KEYORIX_DB_PASSWORD="$WORK_DIR/db-password" \
    --from-file=KEYORIX_ADMIN_PASSWORD="$WORK_DIR/admin-password" \
    --from-file=KEYORIX_BOOTSTRAP_TOKEN="$WORK_DIR/bootstrap-token" >/dev/null

KEYGEN_CFG="$WORK_DIR/keygen.yaml"
(umask 077 && printf 'storage:\n  encryption:\n    enabled: true\n    dek_path: /app/keys/data.key\n    salt_path: /app/keys/kek.salt\n' >"$KEYGEN_CFG")
"$SERVER_BIN" admin encryption key-secret generate --config "$KEYGEN_CFG" \
    --passphrase-file "$WORK_DIR/master-password" \
    --name kmrs-keys-1 --namespace "$NS" --out "$WORK_DIR/keys-1.yaml" >/dev/null 2>"$WORK_DIR/generate.log" \
    || { grep -v 'data.key:\|kek.salt:' "$WORK_DIR/generate.log" >&2; fail "key-secret generate failed"; }
FP1="$(annotation_fp "$WORK_DIR/keys-1.yaml")"
[ -n "$FP1" ] || fail "keys-1.yaml has no keyorix.io/dek-fingerprint annotation"
kubectl create -f "$WORK_DIR/keys-1.yaml" >/dev/null || fail "kubectl create of the key Secret failed"
[ "$(kubectl -n "$NS" get secret kmrs-keys-1 -o jsonpath='{.immutable}')" = "true" ] || fail "the key Secret is not immutable"

HA_SETS=(
    --set server.replicas=2
    --set server.keysSecret.enabled=true
    --set server.keysPersistence.enabled=false
    --set auth.existingSecret=kmrs-auth
    --set auth.existingSecretKeys.adminPassword=true
    --set auth.existingSecretKeys.bootstrapToken=true
    --set server.image.repository=keyorix-server --set server.image.tag="$IMAGE_TAG"
    --set web.image.repository=keyorix-web --set web.image.tag="$IMAGE_TAG"
)
helm install "$REL" "$REPO_ROOT/deploy/helm/keyorix" -n "$NS" "${HA_SETS[@]}" \
    --set server.keysSecret.name=kmrs-keys-1 --wait --timeout 300s >/dev/null \
    || fail "helm install --wait (Secret mode, 2 replicas) failed"
wait_ready_2 "first install"
kubectl -n "$NS" get pvc -o name | grep -q 'server-keys' && fail "Secret mode created a keys PVC"
kubectl -n "$NS" get configmap "${DEPLOY}-config" -o jsonpath='{.data.keyorix\.yaml}' | grep -q 'key_dir_lock: database' \
    || fail "the server config lacks key_dir_lock: database"
read -r POD1 POD2 <<<"$(server_pods | tr '\n' ' ')"
if kubectl -n "$NS" exec "$POD1" -c server -- sh -c 'touch /app/keys/probe' >/dev/null 2>&1; then
    fail "the server's key directory is writable"
fi
[ "$(db_epoch)" = "$FP1" ] || fail "the database's dek.epoch ($(db_epoch)) is not the key Secret's fingerprint ($FP1)"
log "Both replicas Ready ($POD1, $POD2) on kmrs-keys-1 (DEK fingerprint $FP1), keys read-only"

# --- 3. cross-replica write/read ---
kubectl -n "$NS" get secret "${REL}-keyorix-secure-baseline" -o jsonpath='{.data.server\.crt}' | base64 -d >"$WORK_DIR/server-ca.pem"
chmod 600 "$WORK_DIR/server-ca.pem" # the CLI refuses a group- or world-writable CA file
LAST_TOTP_STEP=0
login() { # login <port>; each login uses the NEXT 30 s TOTP step and waits when that step was already used
    local target=$(( $(date +%s) / 30 + 1 ))
    while [ "$target" -le "$LAST_TOTP_STEP" ]; do
        sleep 5
        target=$(( $(date +%s) / 30 + 1 ))
    done
    local code
    code="$(totp "$MFA_SECRET" 30)"
    # totp compiles and runs Go for seconds and may cross a step boundary: record the step after it
    LAST_TOTP_STEP=$(( $(date +%s) / 30 + 1 ))
    KEYORIX_PASSWORD="$ADMIN_PASSWORD" KEYORIX_MFA_CODE="$code" \
        kx login --server "https://localhost:$1" --username admin >/dev/null || fail "login on :$1 failed"
}
read_value() { kx secret get --id 1 --show-value | awk '/^Decrypted Value/{getline; getline; print}'; }
read_named() { kx secret get --name "$1" --show-value | awk '/^Decrypted Value/{getline; getline; print}'; }
port_forward "pod/$POD1" 18291:8080
port_forward "pod/$POD2" 18292:8080
KEYORIX_PASSWORD="$ADMIN_PASSWORD" kx login --server https://localhost:18291 --username admin >/dev/null || fail "login (pod 1) failed"
ENROLL_OUT="$(kx mfa enroll)" || fail "mfa enroll failed"
MFA_SECRET="$(echo "$ENROLL_OUT" | grep -E '^  [A-Z2-7]+$' | tr -d '[:space:]')"
[ -n "$MFA_SECRET" ] || fail "could not parse the MFA secret"
KEYORIX_MFA_CODE="$(totp "$MFA_SECRET")" KEYORIX_PASSWORD="$ADMIN_PASSWORD" kx mfa activate >/dev/null || fail "mfa activate failed"
login 18291
(cd "$CLI_HOME" && umask 077 && printf '%s' 'kmrs-cross-replica-value' >./v.txt \
    && kx secret create --name kmrs-cross-replica --from-file ./v.txt --project 1 --environment 1 >/dev/null) \
    || fail "secret create through pod 1 failed"
login 18292
[ "$(read_value)" = "kmrs-cross-replica-value" ] || fail "pod 2 cannot read what pod 1 wrote"
log "Written through $POD1, read back through $POD2"
stop_port_forwards

# --- 4. DEK rotation in Secret mode ---
log "Rotation: scale to 0, maintenance pod, unpack the live Secret into its workspace, rotate, export a new Secret"
scale_to_zero
maint_up
kubectl -n "$NS" get secret kmrs-keys-1 -o yaml \
    | mexec /app/keyorix-server admin encryption key-secret unpack --in - --dir /ws/ws >/dev/null 2>"$WORK_DIR/unpack.log" \
    || { grep -v 'data.key:\|kek.salt:' "$WORK_DIR/unpack.log" >&2; fail "key-secret unpack in the maintenance pod failed"; }
ws_config
if [ "${KEYORIX_KMRS_REDPROOF_SKIP_ROTATE:-0}" = "1" ]; then
    # Red proof only: everything below must fail when no rotation happened.
    log "RED PROOF RUN: skipping admin encryption rotate"
else
    madmin encryption rotate --confirm </dev/null >"$WORK_DIR/rotate.log" 2>&1 \
        || { tail -5 "$WORK_DIR/rotate.log" >&2; kubectl -n "$NS" logs "deploy/${REL}-keyorix-postgresql" --tail 15 >&2 || true
             fail "admin encryption rotate in the maintenance pod failed"; }
fi
# Inside a pod `export --out -` is refused (stdout would be the pod log): write the
# manifest to the workspace PVC (0600), then copy it out through exec stdout.
madmin encryption key-secret export \
    --name kmrs-keys-2 --namespace "$NS" --out /ws/keys-2.yaml </dev/null >/dev/null 2>"$WORK_DIR/export.log" \
    || { tail -3 "$WORK_DIR/export.log" >&2; fail "key-secret export after the rotation failed"; }
(umask 077 && mexec cat /ws/keys-2.yaml </dev/null >"$WORK_DIR/keys-2.yaml") || fail "copying the new manifest out of the maintenance pod failed"
mexec rm -f /ws/keys-2.yaml
FP2="$(annotation_fp "$WORK_DIR/keys-2.yaml")"
[ -n "$FP2" ] && [ "$FP2" != "$FP1" ] || fail "the rotation did not produce a new DEK fingerprint (before $FP1, after ${FP2:-none})"
[ "$(db_epoch)" = "$FP2" ] || fail "the database's dek.epoch ($(db_epoch)) is not the new Secret's fingerprint ($FP2)"
kubectl create -f "$WORK_DIR/keys-2.yaml" >/dev/null || fail "kubectl create of the new key Secret failed"
maint_down
log "Rotated: DEK fingerprint $FP1 -> $FP2, new Secret kmrs-keys-2"

log "A pod started on the OLD key Secret must be refused (DEK epoch)"
kubectl -n "$NS" scale "deploy/$DEPLOY" --replicas=1 >/dev/null
REFUSED=""
for _ in $(seq 1 36); do
    for p in $(server_pods); do
        if kubectl -n "$NS" logs "$p" -c server --previous 2>/dev/null | grep -q "DEK is not the DEK the database is encrypted under" \
            || kubectl -n "$NS" logs "$p" -c server 2>/dev/null | grep -q "DEK is not the DEK the database is encrypted under"; then
            REFUSED="$p"
        fi
    done
    [ -n "$REFUSED" ] && break
    sleep 5
done
[ -n "$REFUSED" ] || fail "a server on the old key Secret was not refused"
[ "$(ready_count)" = "0" ] || fail "a server on the old key Secret became Ready"
log "Refused as expected: $REFUSED"

helm upgrade "$REL" "$REPO_ROOT/deploy/helm/keyorix" -n "$NS" --reuse-values \
    --set server.keysSecret.name=kmrs-keys-2 --set server.replicas=2 --wait --timeout 300s >/dev/null \
    || fail "helm upgrade to the new key Secret failed"
wait_ready_2 "after the upgrade"
read -r POD1 POD2 <<<"$(server_pods | tr '\n' ' ')"
port_forward "pod/$POD1" 18293:8080
port_forward "pod/$POD2" 18294:8080
login 18293
[ "$(read_value)" = "kmrs-cross-replica-value" ] || fail "the secret written before the rotation does not read after it (pod 1)"
(cd "$CLI_HOME" && umask 077 && printf '%s' 'kmrs-post-rotation-value' >./v2.txt \
    && kx secret create --name kmrs-post-rotation --from-file ./v2.txt --project 1 --environment 1 >/dev/null) \
    || fail "secret create through pod 1 after the rotation failed"
login 18294
[ "$(read_value)" = "kmrs-cross-replica-value" ] || fail "the secret written before the rotation does not read after it (pod 2)"
[ "$(read_named kmrs-post-rotation)" = "kmrs-post-rotation-value" ] || fail "pod 2 cannot read the secret pod 1 wrote after the rotation"
stop_port_forwards
log "Both replicas on kmrs-keys-2 read the secret written before the rotation and the one written after it"

# --- 5. rolling restart ---
log "Rolling restart"
kubectl -n "$NS" rollout restart "deploy/$DEPLOY" >/dev/null
kubectl -n "$NS" rollout status "deploy/$DEPLOY" --timeout 300s >/dev/null || fail "rolling restart did not complete"
wait_ready_2 "after the rolling restart"
read -r POD1 _ <<<"$(server_pods | tr '\n' ' ')"
port_forward "pod/$POD1" 18295:8080
login 18295
[ "$(read_value)" = "kmrs-cross-replica-value" ] || fail "the secret does not read after the rolling restart"
stop_port_forwards

# --- 5b. kill a replica during writes; helm upgrade with two replicas under writes ---
# A writer loop creates one secret per iteration through a port-forward to a pod
# picked from the live pod list (alternating), and records a name in acked.txt only
# when the CLI exits 0 (the server acknowledged it). A failed attempt (the pod is
# being killed or replaced) is recorded in failed.txt and is not a loss. After each
# disturbance every acked name must be listed through both replicas.
ACKED="$WORK_DIR/acked.txt"
FAILED="$WORK_DIR/failed.txt"
: >"$ACKED"
: >"$FAILED"
writer() {
    local i=0 pods target name pf
    while [ ! -e "$WORK_DIR/stop-writer" ]; do
        i=$((i + 1))
        name="kmrs-load-$i"
        pods="$(server_pods | tr '\n' ' ')"
        # shellcheck disable=SC2086
        set -- $pods
        [ "$#" -gt 0 ] || { sleep 1; continue; }
        shift $((i % $#))
        target="$1"
        kubectl -n "$NS" port-forward "pod/$target" 18298:8080 >/dev/null 2>&1 &
        pf=$!
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            (exec 3<>/dev/tcp/127.0.0.1/18298) 2>/dev/null && exec 3>&- && break
            sleep 0.5
        done
        printf '%s' "$name" >"$CLI_HOME/load-value.txt"
        if (cd "$CLI_HOME" && timeout 20 env HOME="$CLI_HOME" KEYORIX_CA_FILE="$WORK_DIR/server-ca.pem" "$CLI_BIN" secret create \
            --name "$name" --from-file ./load-value.txt --project 1 --environment 1 >/dev/null 2>"$WORK_DIR/writer.err"); then
            echo "$name" >>"$ACKED"
        else
            echo "$name" >>"$FAILED"
        fi
        kill "$pf" >/dev/null 2>&1 || true
        wait "$pf" 2>/dev/null || true
    done
}
start_writer() { rm -f "$WORK_DIR/stop-writer"; writer & WRITER_PID=$!; }
stop_writer() {
    : >"$WORK_DIR/stop-writer"
    [ -n "$WRITER_PID" ] && wait "$WRITER_PID" 2>/dev/null || true
    WRITER_PID=""
}
wait_acked() { # wait_acked <count>: block until acked.txt has at least <count> lines
    for _ in $(seq 1 180); do
        [ "$(wc -l <"$ACKED")" -ge "$1" ] && return 0
        sleep 1
    done
    tail -n 3 "$WORK_DIR/writer.err" >&2 || true
    fail "the writer acknowledged fewer than $1 writes in 180 s"
}
verify_acked() { # verify_acked <label>: every acknowledged name is listed through each replica
    local label="$1" p missing listed offset page_ok shown
    read -r POD1 POD2 <<<"$(server_pods | tr '\n' ' ')"
    for p in "$POD1" "$POD2"; do
        listed=0
        for _ in 1 2 3 4 5; do # a fresh port-forward can refuse its first connection
            port_forward "pod/$p" 18298:8080 # the CLI credentials name https://localhost:18298
            # the server caps a page at 100 rows (larger values are ignored): read every page
            : >"$WORK_DIR/list.txt"
            offset=0
            page_ok=1
            while :; do
                if ! kx secret list --project 1 --limit 100 --offset "$offset" >"$WORK_DIR/page.txt" 2>"$WORK_DIR/list.err"; then
                    page_ok=0
                    break
                fi
                cat "$WORK_DIR/page.txt" >>"$WORK_DIR/list.txt"
                shown="$(sed -n 's/.*Showing: \([0-9][0-9]*\).*/\1/p' "$WORK_DIR/page.txt" | head -n 1)"
                [ "${shown:-0}" -ge 100 ] || break
                offset=$((offset + 100))
            done
            if [ "$page_ok" = "1" ]; then
                listed=1
                break
            fi
            stop_port_forwards
            sleep 3
        done
        [ "$listed" = "1" ] || { tail -n 3 "$WORK_DIR/list.err" >&2; fail "$label: secret list through $p failed"; }
        missing=0
        while read -r name; do
            grep -qw -- "$name" "$WORK_DIR/list.txt" || { missing=$((missing + 1)); echo "missing through $p: $name" >&2; }
        done <"$ACKED"
        [ "$missing" = "0" ] || fail "$label: $missing acknowledged write(s) lost, seen through $p"
        stop_port_forwards
    done
    log "$label: all $(wc -l <"$ACKED") acknowledged writes listed through both replicas ($(wc -l <"$FAILED") attempts failed unacknowledged)"
}

log "Kill one replica during writes"
read -r POD1 POD2 <<<"$(server_pods | tr '\n' ' ')"
# The CLI credentials name the server URL, so log in once on the writer's port (18298): the
# token is the same whichever pod that port-forward reaches.
port_forward "pod/$POD1" 18298:8080
login 18298
stop_port_forwards
start_writer
wait_acked 6
BEFORE_KILL="$(wc -l <"$ACKED")"
kubectl -n "$NS" delete pod "$POD1" --grace-period=0 --force >/dev/null 2>&1 || fail "could not kill $POD1"
log "Killed $POD1 after $BEFORE_KILL acknowledged writes"
wait_acked $((BEFORE_KILL + 8))
for _ in $(seq 1 60); do
    [ "$(ready_count)" = "2" ] && break
    sleep 3
done
[ "$(ready_count)" = "2" ] || fail "the killed replica was not replaced (Ready: $(ready_count))"
stop_writer
verify_acked "after killing a replica"

log "helm upgrade with two replicas, under writes"
# A new image tag (same build) is a real pod-template change: a rolling update.
docker tag "keyorix-server:${IMAGE_TAG}" "keyorix-server:${IMAGE_TAG}-up"
kind load docker-image "keyorix-server:${IMAGE_TAG}-up" --name "$CLUSTER_NAME" >/dev/null
start_writer
wait_acked $(($(wc -l <"$ACKED") + 4))
helm upgrade "$REL" "$REPO_ROOT/deploy/helm/keyorix" -n "$NS" --reuse-values \
    --set server.image.tag="${IMAGE_TAG}-up" --wait --timeout 300s >/dev/null \
    || { stop_writer; fail "helm upgrade with two replicas failed"; }
wait_acked $(($(wc -l <"$ACKED") + 4))
stop_writer
wait_ready_2 "after the upgrade"
verify_acked "after helm upgrade with two replicas"

# --- 6. verify-audit ---
log "verify-audit against the release's database (replicas stopped)"
scale_to_zero
maint_up
# A fresh workspace from the Secret the replicas run on now (kmrs-keys-2).
mexec rm -rf /ws/ws
kubectl -n "$NS" get secret kmrs-keys-2 -o yaml \
    | mexec /app/keyorix-server admin encryption key-secret unpack --in - --dir /ws/ws >/dev/null 2>&1 \
    || fail "key-secret unpack of kmrs-keys-2 in the maintenance pod failed"
ws_config
madmin audit export-checkpoint-key --output /ws/checkpoint.key </dev/null >/dev/null 2>"$WORK_DIR/ckpt.log" \
    || { tail -3 "$WORK_DIR/ckpt.log" >&2; fail "admin audit export-checkpoint-key failed"; }
set +e
madmin verify-audit --checkpoint-key-file /ws/checkpoint.key </dev/null >"$WORK_DIR/verify-audit.txt" 2>&1
VERIFY_RC=$?
set -e
[ "$VERIFY_RC" = "0" ] || { tail -20 "$WORK_DIR/verify-audit.txt" >&2; fail "verify-audit exit $VERIFY_RC, want 0 (VALID)"; }
grep -q '^Verdict: VALID$' "$WORK_DIR/verify-audit.txt" || { tail -5 "$WORK_DIR/verify-audit.txt" >&2; fail "verify-audit exited 0 without 'Verdict: VALID'"; }
mexec rm -rf /ws/ws /ws/checkpoint.key
maint_down
kubectl -n "$NS" delete pvc "$WS_PVC" --wait=true >/dev/null
log "verify-audit (maintenance pod): $(grep -m1 '^Verdict: ' "$WORK_DIR/verify-audit.txt")"

if [ "${KEYORIX_KMRS_REDPROOF_SKIP_ROTATE:-0}" = "1" ]; then
    fail "red proof run reached the end: the rotation checks did not notice that no rotation happened"
fi

log "MULTI-REPLICA SECRET-MODE E2E PASSED"
