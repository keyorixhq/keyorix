# Enable the Kubernetes operator (secrets as native Kubernetes Secrets)

**What it gives you.** You write a `KeyorixSecret` object that names Keyorix references
(`project/environment/name`). The operator reads them and keeps a normal Kubernetes Secret up
to date, so your pods use `envFrom` or a volume as usual and never talk to Keyorix. When a
value changes in Keyorix, the Kubernetes Secret follows within the refresh interval. Full
reference: [k8s-operator.md](k8s-operator.md). If you prefer one agent with no CRD, see
[k8s-sync.md](k8s-sync.md); for External Secrets Operator, see [k8s-eso.md](k8s-eso.md).

## What enabling takes

**There is no setting in `keyorix.yaml` and no restart of the Keyorix server.** The operator
runs in your cluster and calls the Keyorix API over HTTPS. You need:

| Need | Detail |
|---|---|
| A cluster and `helm` + `kubectl` | The chart installs a CRD, so the person installing needs rights to create CRDs (usually a cluster administrator). |
| The chart | `deploy/helm/keyorix-operator` in a checkout of the repository at your release tag. The release also publishes it as `oci://ghcr.io/keyorixhq/charts/keyorix-operator` (not verified: that registry was not reachable from the session that wrote this page). The operator image is `ghcr.io/keyorixhq/keyorix-operator`. |
| A reachable Keyorix server | `https://` only. The cluster must be able to open that address; for a certificate from a private CA set the chart's `caBundle` ([k8s-operator.md, Trusting a private CA](k8s-operator.md#trusting-a-private-ca)). |
| A machine token | An identity with `project_viewer` on the project the secrets live in. A token with no role cannot read anything: see [howto-members-and-ci.md](howto-members-and-ci.md). |
| A namespace choice | By default one operator instance watches `KeyorixSecret` objects in **its own namespace only**. Install it in the namespace of your application, or list namespaces with `watchNamespaces`. Never the Keyorix server's namespace: [Where not to install the operator](k8s-operator.md#where-not-to-install-the-operator). |

## Steps

**1. Make the token** (as a project administrator, with the `keyorix` CLI):

```bash
keyorix machine create --project payments --name k8s-operator --type k8s
keyorix machine grant-role k8s-operator --project payments --role project_viewer
keyorix machine token issue k8s-operator --project payments --name cluster-a \
  --expires-in-days 90 --output-file ./k8s-operator.token
```

**2. Install the operator** into the namespace where your application runs (here `app`).
`allowedServers` is required: without it the operator starts, looks healthy, and refuses every
`KeyorixSecret` with "server not in allowedServers".

Put the setting in a values file, `operator-values.yaml`:

```yaml
allowedServers:
  - https://keyorix.example.com
```

```bash
helm install keyorix-operator deploy/helm/keyorix-operator -n app --create-namespace \
  -f operator-values.yaml
kubectl -n app rollout status deploy/keyorix-operator-keyorix-operator
```

To serve several namespaces from one install, add a `watchNamespaces:` list (`app`, `team-b`)
to the same file. For every namespace set `rbac.clusterScoped: true` instead (the two cannot be
combined). Choosing between them:
[k8s-operator.md](k8s-operator.md#choosing-a-namespace-scope-adr-076).

**3. Store the token as a Secret, with the label the operator requires.** The operator
refuses a token Secret without this label. The token file ends with a newline, and the
operator does not trim the stored value, so strip it into a second file first (`--from-file`
on the original would keep the newline). Both files are owner-only (`umask 077`), and the
token is in no command's argument list, where every local user could read it with `ps`
while the command runs:

```bash
umask 077
tr -d '\n' < ./k8s-operator.token > ./k8s-operator.token.trimmed
kubectl -n app create secret generic keyorix-token --from-file=token=./k8s-operator.token.trimmed
kubectl -n app label secret keyorix-token secrets.keyorix.io/token-secret=true
```

Then delete `./k8s-operator.token` and `./k8s-operator.token.trimmed` from your machine.

**4. Ask for a secret.** Apply this, with your own server, key names and references:

```yaml
apiVersion: secrets.keyorix.io/v1alpha1
kind: KeyorixSecret
metadata:
  name: db-creds
  namespace: app
spec:
  server: https://keyorix.example.com
  tokenSecretRef: { name: keyorix-token, key: token }
  refreshInterval: 5m
  target: { name: db-creds, type: Opaque }
  data:
    - secretKey: DB_PASSWORD
      ref: payments/production/db-password
```

## Check that it works

```bash
kubectl -n app get keyorixsecret db-creds     # READY should be True
kubectl -n app get secret db-creds            # the Kubernetes Secret now exists
```

`READY` stays `False` with a message when something is wrong. The usual causes, in the order
to look: `server not in allowedServers` (step 2), `missing the required label` (step 3),
`Insufficient permissions` or a 403 (the token has no role, or not on this project: step 1),
`KeyorixUnreachable` (the cluster cannot reach the server). Deleting the `KeyorixSecret`
deletes the Secret it created.

What was run for this page: the three `machine` commands against a real server (the same
commands as in [howto-members-and-ci.md](howto-members-and-ci.md), including a read with the
resulting token), and `helm lint` and `helm template` on the chart, with and without
`watchNamespaces`. **Not run: the install and the `KeyorixSecret` steps on a live cluster**
(no cluster was available in the session that wrote this page). The label requirement comes
from the operator code (`operator/internal/controller/keyorixsecret_controller.go`) and the
chart's example file, not from a run.

## If you are not an administrator

Ask your Keyorix administrator and your cluster administrator, and tell them: "Please install
the Keyorix operator in namespace `<namespace>` with `allowedServers` set to our Keyorix
address, and give me a Keyorix machine token with `project_viewer` on project `<project>`
(`keyorix machine create`, `grant-role`, `token issue`). See docs/howto-enable-k8s-operator.md.
Nothing needs to change on the Keyorix server."
