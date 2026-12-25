#!/usr/bin/env bash
# seed-native.sh -- seeds a throwaway NATIVE OpenBao/Vault dev server (no Docker) with a realistic
# tree for a full `keyorix-migrate vault` run: scan, dry run, --apply, plan-access, apply-access.
# Counterpart of seed.sh (which starts a container itself); this one only talks to a server that
# something else started, e.g. `bao server -dev` on loopback.
#
# Usage:   VAULT_ADDR=http://127.0.0.1:18200 VAULT_TOKEN=<root token> seed-native.sh [bulk-count]
# Env:     VAULT_ADDR, VAULT_TOKEN (both required; the token is read from the environment, never
#          taken from an argument, never printed, and reaches curl through a 0600 header file, not
#          an argv). The address must be loopback: the script writes mounts, policies and roles.
# Seeds:   KV v2 `secret/` (the dev default), KV v1 `kv1-legacy/`, a second KV v2 `team-b/`;
#          nested paths, a space and unicode in path and key names, multi-line and binary-looking
#          values, an empty value, a ~60 KB value, a KV v2 version soft-deleted behind a live one,
#          a soft-deleted and a destroyed LATEST version, custom metadata, `bulk-count` (default
#          300) small bulk secrets, policies (read, write, glob, templated, deny overlap, a
#          single-secret path, list-only, sudo, KV v1), AppRole roles, Kubernetes auth roles
#          (one exact service account, one wildcard), a userpass user and a token.
# Run once, on a fresh server: a second run adds versions, which breaks the destroyed-latest fixture.
# Output:  prints what it did; every value is a fixed, documented fixture (nothing real).
# Not covered: namespaces, Enterprise features, TLS to the server, auth methods other than the
#          three above, a cluster.
set -euo pipefail

: "${VAULT_ADDR:?VAULT_ADDR is required (loopback dev server)}"
: "${VAULT_TOKEN:?VAULT_TOKEN is required (the dev server root token)}"
BULK="${1:-300}"

# A userinfo part (`http://127.0.0.1:1@example.invalid/`) would match the loopback patterns below
# while curl sends the token to the host after the `@`: refuse any `@` first.
case "$VAULT_ADDR" in
  *@*) echo "seed-native: refusing an address with a userinfo part (@)" >&2; exit 2 ;;
  http://127.0.0.1:*|http://localhost:*|http://\[::1\]:*) ;;
  *) echo "seed-native: refusing to seed a non-loopback address" >&2; exit 2 ;;
esac

log() { printf '▶ %s\n' "$*"; }

SECRET_TMP="$(mktemp -d)"
trap 'rm -rf "$SECRET_TMP"' EXIT
( umask 077; printf 'X-Vault-Token: %s\n' "$VAULT_TOKEN" >"$SECRET_TMP/vault.hdr" )
HDR="@${SECRET_TMP}/vault.hdr"

enc() { jq -rn --arg p "$1" '$p | split("/") | map(@uri) | join("/")'; }

# req METHOD PATH [JSON|-]: path segments are percent-encoded; the body (a JSON argument, or stdin
# when the argument is "-") goes to curl on stdin, never on an argv. A failed request names the
# method and path on stderr (never the body or the token) before the script stops.
req() {
  local method="$1" path body="${3:-}" rc=0
  path="$(enc "$2")"
  if [[ "$body" == "-" ]]; then
    curl -sSf -m 30 -H "$HDR" -X "$method" "${VAULT_ADDR}/v1/${path}" --data-binary @- || rc=$?
  elif [[ -n "$body" ]]; then
    printf '%s' "$body" | curl -sSf -m 30 -H "$HDR" -X "$method" "${VAULT_ADDR}/v1/${path}" --data-binary @- || rc=$?
  else
    curl -sSf -m 30 -H "$HDR" -X "$method" "${VAULT_ADDR}/v1/${path}" || rc=$?
  fi
  if (( rc != 0 )); then
    echo "seed-native: ${method} ${2} failed (curl exit ${rc})" >&2
    return "$rc"
  fi
}
# kv2put PATH KEY VALUE [KEY VALUE ...]: one KV v2 write; jq builds the body so values need no escaping.
kv2put() {
  local path="$1"; shift
  jq -n '{data: ($ARGS.positional | . as $a | reduce range(0; length; 2) as $i ({}; .[$a[$i]] = $a[$i+1]))}' --args -- "$@" \
    | req POST "$path" - >/dev/null
}
policy() { jq -n --arg p "$2" '{policy: $p}' | req PUT "sys/policies/acl/$1" - >/dev/null; }

log "health check ${VAULT_ADDR}"
curl -sSf -m 5 "${VAULT_ADDR}/v1/sys/health" >/dev/null || { echo "seed-native: server not healthy" >&2; exit 1; }

log "mounts: KV v1 kv1-legacy/, KV v2 team-b/ (secret/ is KV v2 in dev mode)"
MOUNTED="$(req GET sys/mounts | jq -r '.data | keys[]')"
grep -qx 'kv1-legacy/' <<<"$MOUNTED" || req POST "sys/mounts/kv1-legacy" '{"type":"kv","options":{"version":"1"}}' >/dev/null
grep -qx 'team-b/' <<<"$MOUNTED" || req POST "sys/mounts/team-b" '{"type":"kv","options":{"version":"2"}}' >/dev/null

log "payments tree (what the access policies below point at)"
kv2put "secret/data/payments/db/primary" username "payments-svc" password "run1-payments-primary-pw-3f9a"
kv2put "secret/data/payments/db/replica" value "run1-payments-replica-pw-71c2"
kv2put "secret/data/payments/api/stripe-key" value "run1-fake-stripe-key-not-real"
kv2put "secret/data/payments/internal/ledger-token" value "run1-ledger-token-5d10"
kv2put "secret/data/payments/team a/crédentials" "密码" "run1-unicode-pw-7a21" "user name" "payments-svc"
kv2put "secret/data/org/team-a/service/web/frontend/prod/session-key" value "run1-deep-session-key-0b5e"
kv2put "secret/data/users/alice/prefs" value "run1-templated-target-1a2b"

log "values: empty, ~60 KB, binary-looking (base64 of random bytes), JSON blob, multi-line PEM-shaped"
kv2put "secret/data/values/empty-value" value ""
kv2put "secret/data/values/large-value" value "$(head -c 45000 /dev/urandom | base64 | tr -d '\n')"
# ~100 KB: over Keyorix's default 64 KiB secret size limit (below the 1 MiB hard maximum), so with the
# default limit it must show up as `toolarge` for this item only: `create` with a warning in the dry
# run, refused by the server on --apply and not written (still counted under `create` in the summary, #6118).
kv2put "secret/data/values/oversized-value" value "$(head -c 75000 /dev/urandom | base64 | tr -d '\n')"
kv2put "secret/data/values/binary-value" value "$(head -c 4096 /dev/urandom | base64 | tr -d '\n')"
kv2put "secret/data/values/json-blob" value '{"nested":{"array":[1,2,3],"flag":true}}'
# A documented fixture, not a key: it does not decode to any RSA key.
# The marker words are joined at run time so this file holds no literal private-key header.
KIND="RSA PRIV""ATE KEY"
kv2put "secret/data/values/pem-key" value "$(printf -- '-----BEGIN %s-----\nMIIBOgIBAAJBAK...run1-fake-pem-not-a-real-key...\n-----END %s-----\n' "$KIND" "$KIND")"
kv2put "secret/data/values/trailing-newline" value $'line one\nline two\n\n'

log "versions: v2 soft-deleted behind a live v5; a soft-deleted LATEST; a destroyed LATEST; custom metadata"
for v in 1 2 3 4 5; do kv2put "secret/data/versioned/rotating-key" value "run1-rotating-v${v}"; done
req POST "secret/delete/versioned/rotating-key" '{"versions":[2]}' >/dev/null
kv2put "secret/data/versioned/soft-deleted-latest" value "run1-will-be-soft-deleted"
req POST "secret/delete/versioned/soft-deleted-latest" '{"versions":[1]}' >/dev/null
kv2put "secret/data/versioned/destroyed-latest" value "run1-will-be-destroyed"
req POST "secret/destroy/versioned/destroyed-latest" '{"versions":[1]}' >/dev/null
req POST "secret/metadata/versioned/rotating-key" \
  '{"custom_metadata":{"owner":"payments-team","ticket":"RUN-1"},"max_versions":10}' >/dev/null

log "KV v1 and the second KV v2 mount"
req POST "kv1-legacy/legacy/db-password" '{"value":"run1-kv1-legacy-pw-91cc"}' >/dev/null
req POST "kv1-legacy/legacy/multi" '{"user":"legacy-svc","pass":"run1-kv1-multi-pw-22ee"}' >/dev/null
req POST "kv1-legacy/legacy/sub dir/ünï" '{"value":"run1-kv1-unicode-33ff"}' >/dev/null
kv2put "team-b/data/standalone-secret" value "run1-team-b-value-44dd"

log "bulk: ${BULK} small KV v2 secrets under secret/bulk/"
export SEED_HDR="$HDR" SEED_ADDR="$VAULT_ADDR"
seq 1 "$BULK" | xargs -P 8 -I{} bash -c '
  printf "{\"data\":{\"value\":\"run1-bulk-value-{}\"}}" | curl -sSf -m 30 -H "$SEED_HDR" -X POST \
    "$SEED_ADDR/v1/secret/data/bulk/secret-{}" --data-binary @- >/dev/null \
    || { echo "seed-native: POST secret/data/bulk/secret-{} failed" >&2; exit 1; }
'

log "policies"
policy run1-payments-read 'path "secret/data/payments/*" { capabilities = ["read"] }'
policy run1-payments-write 'path "secret/data/payments/*" { capabilities = ["create","update","read"] }'
policy run1-glob-readonly 'path "secret/data/*" { capabilities = ["read","list"] }'
policy run1-templated 'path "secret/data/users/{{identity.entity.id}}/*" { capabilities = ["read"] }'
policy run1-deny-overlap 'path "secret/data/payments/*" { capabilities = ["read"] }
path "secret/data/payments/internal/*" { capabilities = ["deny"] }'
policy run1-single-secret 'path "secret/data/payments/db/primary" { capabilities = ["read"] }'
policy run1-list-only 'path "secret/metadata/payments/*" { capabilities = ["list"] }'
policy run1-sudo 'path "sys/policies/*" { capabilities = ["read","sudo"] }'
policy run1-kv1 'path "kv1-legacy/*" { capabilities = ["read"] }'

log "auth methods: AppRole, Kubernetes, userpass; one plain token"
AUTHED="$(req GET sys/auth | jq -r '.data | keys[]')"
enable_auth() { grep -qx "$1/" <<<"$AUTHED" || req POST "sys/auth/$1" "{\"type\":\"$1\"}" >/dev/null; }
enable_auth approle
for r in payments-read payments-write deny-overlap single-secret glob-readonly templated list-only sudo kv1; do
  req POST "auth/approle/role/run1-${r}" "{\"token_policies\":\"run1-${r}\",\"token_ttl\":\"10m\"}" >/dev/null
done
enable_auth kubernetes
FAKE_JWT="$(printf 'h.%s.s' "$(head -c 32 /dev/urandom | base64 | tr -d '\n=+/')")"
# Placeholder values: a dev server has no cluster; they are only accepted, never used to log in.
FAKE_CA="$(printf -- '-----BEGIN CERTIFICATE-----\nMIIBhTCCASugAwIBAgIUrun1fakecertnotreal0wCgYIKoZIzj0EAwIwEjEQMA4G\n-----END CERTIFICATE-----\n')"
jq -n --arg ca "$FAKE_CA" --arg jwt "$FAKE_JWT" \
  '{kubernetes_host:"https://10.96.0.1:443",kubernetes_ca_cert:$ca,token_reviewer_jwt:$jwt}' \
  | req POST "auth/kubernetes/config" - >/dev/null
req POST "auth/kubernetes/role/run1-k8s-exact" \
  '{"bound_service_account_names":"deployer","bound_service_account_namespaces":"prod","token_policies":"run1-payments-read"}' >/dev/null
req POST "auth/kubernetes/role/run1-k8s-wildcard" \
  '{"bound_service_account_names":"*","bound_service_account_namespaces":"default","token_policies":"run1-glob-readonly"}' >/dev/null
enable_auth userpass
req POST "auth/userpass/users/run1-operator" '{"password":"run1-userpass-fixture-pw","policies":"run1-glob-readonly"}' >/dev/null
req POST "auth/token/create" '{"policies":["run1-glob-readonly"],"ttl":"1h","display_name":"run1-issued-token"}' >/dev/null

log "done: KV v2 secret/ + team-b/, KV v1 kv1-legacy/, ${BULK} bulk secrets, 9 policies, 9 AppRole roles, 2 Kubernetes roles, 1 userpass user, 1 token"
