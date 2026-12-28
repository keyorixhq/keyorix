# Keyorix Kubernetes operator

The Keyorix operator reconciles **`KeyorixSecret`** custom resources into native
Kubernetes Secrets and keeps them current as upstream values rotate. It is the
`kubectl apply`-able, per-object-status delivery model — an alternative to the
[sync agent](k8s-sync.md) and the [External Secrets Operator](k8s-eso.md) integration.

| | Operator (this page) | [sync agent](k8s-sync.md) | [ESO](k8s-eso.md) |
|---|---|---|---|
| API | `KeyorixSecret` CRD | Agent config (Helm values) | `ExternalSecret` CRD |
| Reference by | `project/environment/name` | `environment/name` | `project/environment/name` |
| Per-object status | ✅ `Ready` condition | ✗ (one agent status) | ✅ |
| Orphan cleanup | Owner-reference GC | `cleanup: true` (ADR-057) | `creationPolicy: Owner` |
| Best when | You want a native CR | A self-contained agent | You standardise on ESO |

All three read over the same authorized Keyorix API (scoped `secrets.read`, `max_reads`,
suspension, audit) and never log values.

## How it works

For each `KeyorixSecret`, the controller reads the machine-identity token from the
referenced Secret, fetches each value through the by-reference read endpoint
(`GET /api/v1/secrets/value?ref=…`, ADR-059), and creates/updates the target Secret —
**owned by the `KeyorixSecret`**, so deleting the CR garbage-collects the Secret. It then
sets a `Ready` condition and requeues after `refreshInterval`.

A fetch failure is handled differently depending on what it means:

- **Keyorix cannot answer** (server unreachable, timeout, 5xx): the target Secret is left
  completely untouched — no partial write, no wipe. `Ready` goes `False` with its
  historical reason `SyncError` (unchanged, so existing alerts keep firing); the detail is
  in the message, which starts with `KeyorixUnreachable:`; one Warning Event
  `KeyorixUnreachable` is raised when the state is entered (not on every retry),
  `keyorix_operator_fetch_errors_total{reason="unreachable|timeout|server_error"}` counts
  each failed reconcile, and the controller backs off and retries. The first successful
  read raises a Normal Event `KeyorixRecovered` and `Ready` returns to `True`. Other
  failures (token Secret missing or unlabelled, server not in `allowedServers`, a
  Kubernetes API error while applying) are also `SyncError`: `Ready=False`, no
  `KeyorixUnreachable` message prefix, no Event, no dedicated counter.
- **The operator's own credential is rejected** (Keyorix returns **401**: the token in
  `tokenSecretRef` is invalid, expired or rotated): every synced Secret is **kept
  untouched**, whatever `spec.prunePolicy` says. A 401 is about the operator's credential,
  not about this workload's grant, so it is never grounds to wipe. `Ready` goes `False`
  with reason `UpstreamAccessRevoked` (the reason this path has always used, kept so
  existing alerts keep firing even though the Secret is no longer wiped) and a message that
  starts with `KeyorixAuthFailed:`; one Warning Event `KeyorixAuthFailed` is raised when the
  state is entered, `keyorix_operator_auth_failures_total` counts each failed reconcile, and
  the controller retries with backoff. Fix or rotate the token Secret and the next retry
  syncs normally.
- **A read refused with 403** (no recognised code: a WAF, an ingress, a proxy or a network
  rule in front of Keyorix, or a grant that was removed or is being repaired): the target
  Secret is **kept untouched**, whatever `spec.prunePolicy` says. No 403 proves a revocation,
  so the operator never treats it as "gone". `Ready` goes `False` with reason
  `KeyorixAccessDenied` and a message that says nothing was removed and what to check; one
  Warning Event `KeyorixAccessDenied` is raised when the state is entered,
  `keyorix_operator_access_denied_total` counts each failed reconcile, and the controller
  retries with backoff. Removing a workload's grant therefore does **not** clear the cluster
  copy: delete the secret in Keyorix, or suspend it with *Also clear copies synced to
  Kubernetes clusters*. (403 answers that carry a secret-state code, such as a read outside
  the access schedule, keep their own handling below.)
- **Affirmatively gone** (Keyorix returns a 404 carrying
  `details.reason: "secret_not_found"` — the referenced secret was deleted, or this token may
  no longer see it): the target Secret is **wiped** per `spec.prunePolicy` (`Ready` goes
  `False` with reason `UpstreamSecretGone`), subject to the mass-revocation circuit breaker.
  This is deliberate — leaving a previously-synced plaintext value sitting in the cluster
  indefinitely after the secret was deleted would be a worse outcome than a workload losing
  the Secret it depends on.

## Suspended and expired secrets

A Keyorix secret can be *suspended* (an operator's "block value reads" switch; the
server answers `409 SecretSuspended`) or *expire* (`409 SecretExpired`). Neither is a
revoked grant, so neither deletes the target Secret. What happens, by cause:

| Cause | Target Secret | `Ready` | Also raised |
| --- | --- | --- | --- |
| Server **unreachable, timeout, 5xx** | **Never modified or deleted.** Retried with backoff; syncs normally once Keyorix answers | `False`, reason `SyncError` (unchanged), message `KeyorixUnreachable: …` | Warning Event `KeyorixUnreachable` (once on entry), counter `keyorix_operator_fetch_errors_total{reason="unreachable\|timeout\|server_error"}`, Normal Event `KeyorixRecovered` on recovery |
| Token Secret missing / unlabelled, apply error | **Never modified or deleted.** Retried with backoff | `False`, reason `SyncError` | — |
| **401** — the operator's own credential rejected | **Kept** (never wiped, whatever `prunePolicy` is). Retried with backoff; syncs normally once the token is fixed | `False`, reason `UpstreamAccessRevoked` (historical reason, kept for alerts), message `KeyorixAuthFailed: …` | Warning Event `KeyorixAuthFailed`, counter `keyorix_operator_auth_failures_total` |
| **404 without `details.reason: "secret_not_found"`** — a proxy, a wrong `keyorixURL` path, a server older than the operator | **Kept** (never wiped). Retried with backoff | `False`, reason `SyncError`, message says the server did not recognise the request and that operator and server must come from the same release | — (the `Ready` condition only) |
| **403 without a recognised code** — a proxy, WAF, ingress or network rule, or a removed grant | **Kept** (never wiped, whatever `prunePolicy` is). Retried with backoff; syncs normally once the read is allowed again | `False`, reason `KeyorixAccessDenied`, message says nothing was removed and what to check | Warning Event `KeyorixAccessDenied` (once on entry), counter `keyorix_operator_access_denied_total` |
| **Reasoned 404** — secret deleted | **Pruned per `spec.prunePolicy`** (Delete by default; Keep leaves it), behind the mass-revocation circuit breaker | `False`, reason `UpstreamSecretGone` | — |
| Referenced secret **expired** | **Only that ref's keys are retained** (last value kept, never overwritten or deleted); the other refs' keys in the same Secret keep syncing in the same single update. When every ref is held nothing is written | `False`, reason `SourceSecretExpired` (the message names the held keys) | `SourceSecretHealthy=False`, Warning Event `SourceSecretExpired`, gauge `expired` |
| Referenced secret **suspended**, `spec.onSuspend: Retain` (default) | **Only that ref's keys are retained**, as above | `False`, reason `SourceSecretSuspended` | `SourceSecretHealthy=False`, Warning Event `SourceSecretSuspended`, gauge `suspended` |
| Referenced secret **suspended**, `spec.onSuspend: Clear` | The keys of suspended refs are **emptied** (also while another ref of the same target is expired: that one's keys are held, only the suspended ref's keys are cleared); keys of readable refs stay current. The Secret object is never deleted, and a Secret the operator does not own is never touched | `True` (the rest synced) | as above |
| Referenced secret **suspended with "also clear copies synced to Kubernetes clusters"** (chosen by whoever suspended it), any `spec.onSuspend` | Treated as `onSuspend: Clear` **for that ref and that suspension**, even when the resource says `Retain`: its keys are **emptied** with exactly the Clear semantics above (the Secret object is never deleted, a Secret the operator does not own is never touched, other refs' keys follow their own state) | `True` (the rest synced) | as above; the condition message adds `synced copies cleared at the suspension's request: <refs>` |
| Within **30, 7 or 1 days** of expiring | Syncs normally | `True` | `SourceSecretHealthy=False` reason `SourceSecretExpiring`, Warning Event when each window is first entered, gauge `expiring` |
| Resumed / extended | Next reconcile (within `spec.refreshInterval`) **restores** the data under the same name, labels and owner | `True` | condition removed, Normal Event `SourceSecretRecovered`, gauge back down |

**Clearing copies for one suspension (a compromise response).** `spec.onSuspend` is the
resource's standing policy. The person suspending a secret can override it for that one
suspension by choosing *Also clear copies synced to Kubernetes clusters* (web dialog,
`keyorix secret suspend --id N --clear-synced-copies`, or `clear_synced_copies: true` on
`POST /api/v1/secrets/{id}/suspend`). The server then answers the operator's read with
`409 SecretSuspended` plus `details: {"clear_synced_copies": true}`, and the operator
empties that reference's keys on its next reconcile, whatever `spec.onSuspend` says. This
also holds when the secret has expired as well: the server checks expiry first and answers
`409 SecretExpired` carrying the same `details`, which the operator and `keyorix-k8s-sync`
treat as suspended-with-clear (an expired secret that is *not* suspended with the choice
still keeps its copies). The
choice lives only as long as the suspension: resuming removes it and the next reconcile
restores the data. It needs the same permission as suspending and is recorded in the
`secret.suspended` audit event (`clear_synced_copies=true`), committed in the same
transaction as the status change and the choice: if the audit log cannot record it, the
request fails (500, error code `SuspendAuditUnavailable`) and nothing changes, and the error
says to *suspend without clearing synced copies to cut access immediately* (the CLI names the
command, the web dialog offers it as one click). A plain suspend is never blocked by the audit log, so it blocks reads at
once; repeat the suspend with the choice once the audit log is back. Suspending only blocks reads
from Keyorix: a copy already in a cluster, a log or a build stays valid until the secret
is rotated at its source, so rotate after a compromise. An operator that predates this
field ignores the detail and follows `spec.onSuspend` (the safe direction: it never clears
more than the resource allows). Keyorix does not record which clusters hold copies, so the
dialog offers the option without listing them.

The project-wide freeze takes the same choice: *Freeze all secrets* in the project's
Settings tab (checkbox in the dialog), `keyorix project suspend-secrets --id N
--clear-synced-copies`, or `clear_synced_copies: true` on
`POST /api/v1/projects/{id}/secrets/suspend-all`. It needs the same permission as the
project freeze (`secrets.write` on the project, plus write authority over each secret) and
marks every secret it suspends exactly as a single-secret suspend would, so the operator
sees the same `details.clear_synced_copies` per secret. One `secret.bulk_suspend_attempted`
audit event records the choice and how many secrets were targeted before any secret is
touched (if it cannot be recorded, nothing is suspended); each secret also gets its own
`secret.suspended` event, committed in the same transaction as that secret's status change
and marker (a secret whose event cannot be recorded stays active and is not counted, and the
freeze stops there). Both refusals answer 500 with the same advice: *suspend without
clearing to cut access now* (a plain freeze).
`resume-all` removes the choice from every secret it resumes.

A reasoned 404 is a different signal and still follows `spec.prunePolicy` (see
"How it works"); a 401 or a 403 never wipes. The state-based reconcile above does not back off: it requeues at
`refreshInterval`, so a resume is picked up within one interval.

**What running workloads see.** The operator only changes the Secret object:

- Pods that took the value as **environment variables** keep what they started with until
  they restart — the environment of a running container never changes.
- Pods that **mount the Secret as a volume** follow the Secret: with `Retain` the files
  stay; with `Clear` the files disappear (after the kubelet's sync delay, typically up to a
  minute) and reappear after the resume. Mounts with `subPath` never update.
- **New pods** that need a key `Clear` removed fail with `CreateContainerConfigError`
  (a `secretKeyRef` to a missing key, or a Secret volume without `optional: true` whose
  Secret has no such item) until the secret is resumed. With `Retain`, new pods start with
  the retained value.

Metric: `keyorix_operator_source_secrets{state="suspended|expired|expiring"}` is the number
of `KeyorixSecret`s currently in each state.

## Install

The operator ships as a Helm chart that installs the CRD, controller, ServiceAccount, and
RBAC:

```sh
helm install keyorix-operator deploy/helm/keyorix-operator \
  -n keyorix-system --create-namespace \
  --set 'allowedServers[0]=https://keyorix.internal' \
  --set 'watchNamespaces={app}'
kubectl -n keyorix-system rollout status deploy/keyorix-operator-keyorix-operator
```

**`watchNamespaces` must list every namespace that holds a `KeyorixSecret`.** Without it
the operator watches only the namespace it is installed into (`keyorix-system` above), so
a `KeyorixSecret` in `app` is never reconciled and nothing reports why: it is not watched,
so it gets no condition, no Event and no metric. The Usage steps below create the token
Secret and the `KeyorixSecret` in `app`, so this example lists `app`. See
[Choosing a namespace scope](#choosing-a-namespace-scope-adr-076).

**`allowedServers` is required to sync anything.** It's the confused-deputy control: a
`KeyorixSecret`'s `spec.server` must match one of these trusted base URLs, or the
reconciler rejects the CR outright (fail closed) — without it, the controller starts
fine (`helm install` succeeds, the pod goes `Ready`) but every `KeyorixSecret` fails
with `Ready=False`/`SyncError` and a "server not in allowedServers" message, which is
easy to miss since nothing about the install itself looks broken. Set it to every
Keyorix base URL (`https://host`, no path) a `KeyorixSecret` in this cluster is allowed
to point at.

For HA, run multiple replicas with leader election (only one is active):

```sh
helm upgrade keyorix-operator deploy/helm/keyorix-operator -n keyorix-system \
  --reuse-values --set replicas=2 --set leaderElection=true
```

`--reuse-values` keeps `allowedServers` and `watchNamespaces` from the install: without it
`helm upgrade` resets every value to the chart default, and the operator would again
reconcile only its own namespace with an empty `allowedServers`.

### Choosing a namespace scope (ADR-076)

**By default, a single operator instance watches `KeyorixSecret` CRs in its own release
namespace only** — its RBAC (a `Role`/`RoleBinding` pair) is scoped accordingly, and the
manager itself defaults to the same namespace (read from `POD_NAMESPACE`, set via the
Downward API). This is the least-privilege choice: an unmodified `helm install` never
grants the operator access to Secrets outside the namespace you installed it into.

Two opt-in modes cover broader deployments, both resolved from the same two values so they
can never disagree with each other (`_helpers.tpl`'s `kxop.scope` — see the chart's
[README](../deploy/helm/keyorix-operator/README.md#rbac) for the underlying mechanism):

- **Bounded multi-namespace** — one operator instance managing a known, fixed set of
  namespaces (e.g. all of one team's tenants). Set `watchNamespaces`:

  ```sh
  helm install keyorix-operator-team-a deploy/helm/keyorix-operator -n team-a \
    --set 'watchNamespaces={team-a,team-b}'
  ```

  RBAC is bound via a namespace-scoped `RoleBinding` in each listed namespace; the manager
  watches exactly those namespaces.

- **Cluster-wide** — one operator instance managing `KeyorixSecret` CRs in *every*
  namespace, with no static list. Set `rbac.clusterScoped: true` explicitly:

  ```sh
  helm install keyorix-operator deploy/helm/keyorix-operator -n keyorix-system \
    --create-namespace --set rbac.clusterScoped=true
  ```

  RBAC is bound via a cluster-wide `ClusterRoleBinding` — this is now the **only** way to
  get that grant; it is no longer the default. **Do not run this mode on a cluster that
  hosts the Keyorix server**: it covers the server's namespace too (see
  [Where not to install the operator](#where-not-to-install-the-operator)). `watchNamespaces` and
  `rbac.clusterScoped: true` are mutually exclusive — setting both makes the chart refuse
  to render (`helm template`/`helm install` fails with an error naming both values), rather
  than silently picking one.

**Upgrading from a chart version older than this default change?** Two scenarios:

- **You relied on the old cluster-wide default (neither value set).** Add
  `--set rbac.clusterScoped=true` to your `helm upgrade` to preserve that behavior across
  the upgrade. Without it, the operator narrows to its own release namespace only, which
  may stop it from reconciling `KeyorixSecret` CRs in other namespaces it previously
  watched.
- **You already set `watchNamespaces`.** `rbac.clusterScoped` defaulted to `true` before
  this release, and a plain `helm upgrade` (without `--reset-values`) carries forward a
  release's previously-recorded values by default — so your install is very likely already
  in the now-rejected combination (`rbac.clusterScoped=true` + `watchNamespaces` set). The
  upgrade will refuse to render at all, with an error containing:
  `rbac.clusterScoped=true and watchNamespaces=[...] are both set -- these are mutually
  exclusive (ADR-076)`. This is a hard block on the upgrade itself, not a permissions
  change — add `--set rbac.clusterScoped=false` explicitly to your `helm upgrade` (or the
  equivalent in your values file) to clear it.

See the CHANGELOG's `BREAKING` entry for this release for the full detail.

### Where not to install the operator

**Never bind the operator to the namespace of the Keyorix server.** The operator's
ServiceAccount gets get/list/watch/create/update/patch/delete on every Secret in each
namespace it watches (Kubernetes RBAC cannot narrow that by label). In the server's
namespace those Secrets include the master password, the database password, the bootstrap
token and the server and Postgres TLS keys: a compromised operator process or a stolen
ServiceAccount token could read them, and changing or deleting the master password Secret
makes the stored secrets undecryptable after the next server restart. Install the operator
in its own namespace (or the application's) and keep the server's namespace out of
`watchNamespaces`.

What the chart enforces:

| Mode | Check |
|---|---|
| Default (own namespace) and `watchNamespaces` | On `helm install` and `helm upgrade` the chart uses Helm's `lookup` to list the Deployments in every namespace it would bind, and refuses to render if one of them is the Keyorix server chart's server Deployment (label `app.kubernetes.io/component: server` plus the chart's `helm.sh/chart: keyorix-<version>` or `app.kubernetes.io/name: keyorix`). The error names the namespace and the Deployment. |
| `rbac.clusterScoped=true` | No check: this mode includes the server's namespace by definition. Do not use it on a cluster that hosts the Keyorix server; `NOTES.txt` prints the same warning. |

Limits of the check:

- **`helm template`, Argo CD and Flux do not run it.** `lookup` returns nothing when Helm
  renders without a cluster connection, so those paths render without refusing. If you
  deploy through them, keeping the server's namespace out of scope is up to you (a review
  rule or admission policy on the rendered `RoleBinding` namespaces does it).
- It sees only a server already installed by the `keyorix` Helm chart. A server installed
  later, or by other means, is not detected.
- The account running `helm` needs `list` on Deployments in the namespaces checked; without
  it the render fails with the API error.

If you accept the risk (for example a throwaway test cluster), set
`insecureAllowServerNamespace=true`; `NOTES.txt` then prints a warning on every install and
upgrade.

### Trusting a private CA

The operator image trusts public CAs only and has no option to skip certificate checks.
When the Keyorix server's certificate comes from a private or internal CA (the usual case
on an air-gapped site), give the operator
the CA certificate with `caBundle`. Set exactly one source:

```sh
# 1. From an existing ConfigMap (or existingSecret for a Secret) in the operator namespace
kubectl -n keyorix-system create configmap keyorix-ca --from-file=ca.crt=./keyorix-ca.crt
helm upgrade --install keyorix-operator deploy/helm/keyorix-operator -n keyorix-system \
  --set allowedServers[0]=https://keyorix.internal \
  --set caBundle.existingConfigMap=keyorix-ca          # caBundle.key defaults to ca.crt

# 2. Inline: the chart renders the PEM into its own ConfigMap
helm upgrade --install keyorix-operator deploy/helm/keyorix-operator -n keyorix-system \
  --set allowedServers[0]=https://keyorix.internal \
  --set-file caBundle.pem=./keyorix-ca.crt
```

The chart mounts the bundle read-only at `/etc/keyorix-operator/ca/ca.crt` and sets
`SSL_CERT_FILE` to it, which Go's TLS stack reads on Linux. Put every CA that signs a
server in `allowedServers` into the bundle. The manager reads it once at start: an inline
`pem` change rolls the pod by itself (checksum annotation); after changing a referenced
ConfigMap or Secret, run `kubectl -n keyorix-system rollout restart
deploy/keyorix-operator-keyorix-operator`. If the referenced object does not exist, the pod
stays in `ContainerCreating` with a mount event naming it. The chart refuses a render that
sets more than one source, an inline `pem` without a certificate, or one containing a
private key.

A server installed by the `keyorix` chart in the same cluster listens on port 8080 and its
NetworkPolicy admits only its own namespace. To reach it from the operator, add an egress
rule for that port (`networkPolicy.egress.extraRules`) and allow the operator's namespace
in the server's NetworkPolicy; the operator's default egress permits ports 443 and 6443
only.

## Usage

1. Create a least-privilege machine-identity token (ADR-030) Secret in your app
   namespace — give the identity `secrets.read` only for the secrets it will sync:

   ```sh
   umask 077                      # the token file below: owner-only
   printf '%s' "$KEYORIX_MACHINE_TOKEN" > ./operator.token   # builtin: no newline, token in no argument list
   kubectl -n app create secret generic keyorix-token --from-file=token=./operator.token
   kubectl -n app label secret keyorix-token secrets.keyorix.io/token-secret=true
   rm ./operator.token
   ```

   Do not use `--from-literal=token=…`: the token would be in `kubectl`'s argument list,
   which every local user can read (`ps`) while it runs.

   The label is required: the operator refuses to use a Secret without it as
   `tokenSecretRef` (the `KeyorixSecret` stays `Ready=False`, reason `SyncError`, "token
   secret … is missing the required label"). Only a principal that can write Secrets can
   set it, so someone who can only create `KeyorixSecret` resources cannot point the
   operator at an arbitrary Secret.

2. Apply a `KeyorixSecret` (see
   [`examples/keyorixsecret.yaml`](../deploy/helm/keyorix-operator/examples/keyorixsecret.yaml)):

   ```yaml
   apiVersion: secrets.keyorix.io/v1alpha1
   kind: KeyorixSecret
   metadata:
     name: db-creds
     namespace: app
   spec:
     server: https://keyorix.internal
     tokenSecretRef: { name: keyorix-token, key: token }
     refreshInterval: 5m
     target: { name: db-creds, type: Opaque }
     data:
       - secretKey: DB_PASSWORD
         ref: app/production/db-password   # project/environment/name
       - secretKey: API_KEY
         ref: app/production/api-key
   ```

3. Watch it reconcile and consume the Secret as usual:

   ```sh
   kubectl get keyorixsecret -n app          # READY=True, LAST SYNC=…
   kubectl get secret db-creds -n app
   ```

   ```yaml
   envFrom:
     - secretRef: { name: db-creds }
   ```

Deleting the `KeyorixSecret` removes the `db-creds` Secret it created (owner reference).

## Spec reference

| Field | Description |
|---|---|
| `spec.server` | Keyorix base URL (`https://…`). |
| `spec.tokenSecretRef.name` / `.key` | Secret holding the machine token (`key` defaults to `token`). |
| `spec.refreshInterval` | Re-read cadence (default `5m`). |
| `spec.target.name` / `.type` | Target Secret name (defaults to the CR name) and type (default `Opaque`). |
| `spec.data[].secretKey` | Key to set in the target Secret. Must be unique across entries: the CRD rejects duplicates, and a stored CR that still has one is refused by the controller (`Ready=False`, reason `InvalidSpec`, Warning Event `InvalidSpec`, nothing read or written) until it is fixed. |
| `spec.data[].ref` | Keyorix `project/environment/name` reference to read. |

## Status & observability

- `status.conditions[Ready]` — `True` when the target Secret is up to date; `False` on
  failure, with the cause in the message and one of these reasons: `SyncError`
  (any other failure, and also unreachable / timeout / 5xx, where the message starts with
  `KeyorixUnreachable:` — target Secret kept), `InvalidSpec` (duplicate `spec.data[].secretKey`
  — nothing read or written), `UpstreamAccessRevoked` (401 — target Secret kept; the message starts with
  `KeyorixAuthFailed:`), `KeyorixAccessDenied` (403 without a recognised code — target Secret
  kept), `SourceSecretExpired` / `SourceSecretSuspended` (held keys kept, the
  other keys synced), or `UpstreamSecretGone` (a 404 with `details.reason: "secret_not_found"` — wipes the target Secret per `prunePolicy`, see "How
  it works" above).
- `status.lastSyncTime`, `status.syncedHash`, `status.observedGeneration`.
- The manager serves Prometheus metrics on `:8080/metrics` and health probes on
  `:8081/healthz`,`/readyz` (the chart wires both).

### Alert on the operator's own token, and renew it before it expires

The machine token in `tokenSecretRef` expires (90 days unless it was issued with another
lifetime or `--never-expires`). **Nothing warns you ahead of time.** Source secrets get
expiry warnings at 30, 7 and 1 days (see "Suspended and expired secrets"); the operator's own
token does not. The first signal is the 401 on the day it expires, after which the synced
Secrets are kept but stop following Keyorix (see "How it works"). The server has a scan that
notifies global administrators in-app 7 and 1 days before a machine credential expires, but
it runs only when someone calls it (`keyorix system token-expiry-check`) and nothing in the
server schedules it, so it is not a safety net unless you run it from a cron job.

Alert on the counter, which rises on every failed reconcile while the token is rejected:

```yaml
- alert: KeyorixOperatorAuthFailing
  expr: increase(keyorix_operator_auth_failures_total[30m]) > 0
  annotations:
    summary: "The Keyorix operator's token is rejected (401): synced Secrets are no longer refreshed"
```

The same state shows as `Ready=False` with reason `UpstreamAccessRevoked` and a message
starting `KeyorixAuthFailed:` on each `KeyorixSecret`, and as a `KeyorixAuthFailed` Warning
Event. Also write down the expiry date when you issue the token (it is printed with it, and
`keyorix machine token list <name|id> --project <project>` shows it in the `EXPIRES` column)
and renew before then:

1. Issue a new token for the same machine identity, to a new file, so it never reaches your
   terminal history (the old token keeps working until step 3):

   ```sh
   keyorix machine token issue <identity> --project <project> \
     --name "operator-$(date +%Y%m%d)" --output-file ./operator.token
   ```

2. Replace the value in the token Secret. A merge patch keeps the
   `secrets.keyorix.io/token-secret=true` label, which the operator requires; `$(cat …)`
   strips the trailing newline the file ends with, which the operator does not trim. The
   patch goes in a file, not in `-p "…"`: `printf` is a shell builtin, so the token is in
   no process's argument list, where another user of this machine could read it with `ps`
   while `kubectl` runs. `umask 077` makes the patch file owner-only, because it holds the
   token in clear text:

   ```sh
   umask 077
   printf '{"stringData":{"token":"%s"}}' "$(cat ./operator.token)" > ./operator.patch.json
   kubectl -n app patch secret keyorix-token --type merge --patch-file ./operator.patch.json
   ```

   The operator reads the token Secret on every reconcile, so no restart is needed; a
   `KeyorixSecret` that was already failing retries with backoff and recovers on its next
   retry. Check that `kubectl get keyorixsecret -n app` shows `READY=True`.

3. Revoke the old token (`keyorix machine token list <identity> --project <project>` shows
   the ids) and delete `./operator.token` together with `./operator.patch.json`:

   ```sh
   keyorix machine token revoke <identity> <old-token-id> --project <project>
   rm ./operator.token ./operator.patch.json
   ```

## Security

- **Least-privilege token per KeyorixSecret.** Each resource names its own token Secret;
  scope the identity to exactly the secrets it syncs.
- **Token stays in a Secret.** It is read from `tokenSecretRef`, never inlined in the CR.
- **Keyorix-side controls apply.** Every read goes through scoped `secrets.read`,
  `max_reads`, suspension, and audit — avoid pointing the operator at a tight `max_reads`
  secret, since each refresh counts as a read.
- **Not in the server's namespace.** The chart refuses to bind the operator to a namespace
  that holds the Keyorix server, on `helm install`/`helm upgrade` only; see
  [Where not to install the operator](#where-not-to-install-the-operator).
- The controller image is a distroless non-root static binary with a read-only root
  filesystem and all capabilities dropped.

## Uninstalling

`helm uninstall` removes the controller and RBAC. Helm does not delete CRDs it installed;
remove the type explicitly when you want it gone (this also deletes every `KeyorixSecret`
and the Secrets they own):

```sh
kubectl delete crd keyorixsecrets.secrets.keyorix.io
```
