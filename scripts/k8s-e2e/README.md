# scripts/k8s-e2e

Real-cluster end-to-end journeys for the Kubernetes delivery paths (`run.sh`,
`make k8s-e2e`; needs Docker, kind, helm, kubectl, openssl, go). J1 to J7 run
nightly in the workflow "Kubernetes e2e (nightly)"
(`.github/workflows/k8s-e2e-nightly.yml`). The last passing run recorded here,
https://github.com/keyorixhq/keyorix/actions/runs/51037483404, ran J1 to J6; J7 was added
after it and has not yet passed in that workflow. Flow and journey list: the header of `run.sh`.

| Journey | Covers |
|---|---|
| J1 | helm install (bundled Postgres), bootstrap, MFA enrol, CLI secret round-trip |
| J2 | helm lint / template / kubeconform on all three charts, NetworkPolicies exist |
| J3 | operator: `KeyorixSecret` reaches Ready, target Secret value |
| J4 | k8s-sync agent: sync and prune-on-mapping-removal |
| J5 | External Secrets Operator webhook provider |
| J6 | `secureBaseline.existingSecret` (see below) |
| J7 | two server replicas in Secret mode: runs `multi-replica-secret.sh` (see below) |

## J6: secureBaseline.existingSecret

Pre-creates the TLS/metrics Secret, installs the chart pointing at it, then:

- no chart-generated `<fullname>-secure-baseline` Secret exists, and the server,
  web and Postgres workloads mount the pre-created one;
- two `helm upgrade` runs with the same values leave the Secret (resourceVersion
  and a hash of its data), the server certificate, pod UIDs, restart counts,
  workload generations and the `checksum/secure-baseline` annotation identical
  (nothing rolls);
- an upgrade pointed at a Secret missing `server.key` fails with
  `missing required key(s): server.key`, the error contains no PEM and no
  metrics token, and the running release is untouched.

Secret contents are never printed: only hashes and the sanitized error line.

J6 needs only the server and web images and no CLI login, so it runs first and
can run alone, which skips building the operator/k8s-sync images and J1-J5:

```sh
KEYORIX_K8S_E2E_ONLY=j6 KEYORIX_K8S_E2E_CLUSTER=my-cluster ./scripts/k8s-e2e/run.sh
```

J7 also runs alone, with the same two images:

```sh
KEYORIX_K8S_E2E_ONLY=j7 KEYORIX_K8S_E2E_CLUSTER=my-cluster ./scripts/k8s-e2e/run.sh
```

Any other `KEYORIX_K8S_E2E_ONLY` value is refused. In a full run J7 goes last, after the
J1 to J6 namespaces are deleted, because it adds a second PostgreSQL and two server replicas
to the same single-node cluster.

Other knobs: `KEYORIX_K8S_E2E_CLUSTER` (kind cluster name),
`KEYORIX_K8S_E2E_KEEP_CLUSTER=0` (delete the cluster on exit),
`KEYORIX_K8S_E2E_IMAGE_TAG`.

## multi-replica-secret.sh: two replicas in Secret mode

`run.sh` runs it as journey J7 (it passes `KEYORIX_KMRS_CLUSTER`, `KEYORIX_KMRS_KEEP_CLUSTER=1`,
`KEYORIX_KMRS_IMAGE_TAG` and `KEYORIX_KMRS_PREBUILT=1`, so J7 uses `run.sh`'s cluster and images).
It also runs by itself: `scripts/k8s-e2e/multi-replica-secret.sh` installs the chart
with `server.replicas=2` in Secret mode (`server.keysSecret`,
docs/multi-replica-keys.md) on its own kind cluster (`ha-secret-keys-1-kmrs`) when run directly:

- the key Secret comes from `keyorix-server admin encryption key-secret generate`
  (immutable), the auth Secret from `--from-file`; both replicas Ready, no keys PVC,
  `key_dir_lock: database`, the pod's key directory read-only, the database's
  `dek.epoch` equal to the Secret's fingerprint;
- a secret written through one pod reads back through the other;
- a DEK rotation with the replicas stopped, run in a maintenance pod inside the
  release namespace (the release's server image and auth Secret, the server's labels so
  the chart's PostgreSQL NetworkPolicy admits it, a PVC workspace): `key-secret unpack`
  of the live Secret through `kubectl exec -i`, `admin encryption rotate`,
  `key-secret export` as a new Secret. A pod on the old Secret is refused (DEK epoch),
  `helm upgrade` to the new one brings both back, the secret written before the
  rotation reads, and one written after it reads through the other replica.
  `KEYORIX_KMRS_REDPROOF_SKIP_ROTATE=1` skips only the rotate command: the run then
  fails at the fingerprint check;
- a rolling restart;
- one replica killed (`kubectl delete pod --force`) during a stream of
  `secret create` calls, then a `helm upgrade` to a new image tag under the same
  stream: every write the CLI acknowledged is listed through both replicas
  (unacknowledged attempts are allowed to fail);
- `admin verify-audit` with the checkpoint key, in the maintenance pod: VALID.

Status (2026-12-30, VM run, docs/operations/pg-pilot-proof.md 6.5): the script passes
end to end on a kind cluster, including the DEK rotation and `admin verify-audit`
(`Verdict: VALID`) in the maintenance pod; with `KEYORIX_KMRS_REDPROOF_SKIP_ROTATE=1` it
fails at the fingerprint check. The earlier host-side version could not reach the
chart's PostgreSQL: the NetworkPolicy drops a NodePort, and `kubectl port-forward` ends
the forward when the first TLS connection closes
([#5994](https://github.com/keyorixhq/keyorix/issues/5994)).

Key material stays in a 0700 work directory and is never printed. Knobs:
`KEYORIX_KMRS_CLUSTER`, `KEYORIX_KMRS_KEEP_CLUSTER=1`, `KEYORIX_KMRS_IMAGE_TAG`,
`KEYORIX_KMRS_PREBUILT=1` (use `keyorix-server`/`keyorix-web` images already built under that tag),
`KEYORIX_KMRS_SERVER_BIN`/`KEYORIX_KMRS_CLI_BIN` (host binaries built from this checkout beforehand).
It replaces `multi-replica.sh` (two replicas on a ReadWriteMany keys volume), which
the chart now refuses.
