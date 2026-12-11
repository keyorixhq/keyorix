## Helm: the server pod's init containers now request their full CPU limit

**What changes.** The `prepare-files` (secureBaseline) and `prepare-keys` (`server.keysSecret`)
init containers of the server pod used to request `10m` CPU with a `100m` limit. They now request
`100m`, so every container of the pod has requests equal to limits for CPU and memory and
Kubernetes classifies the pod as Guaranteed (it counts init containers too; ADR-100). The limits
are unchanged and there is no new value to set.

**Who notices.** A node must be able to reserve the larger of the init request (`100m`) and the
server container's requests (1 CPU by default) for the pod, so with the default sizing the
scheduling footprint does not change. Only a release that lowered `server.resources` below
`100m` CPU sees the pod's effective request rise to `100m`.

**Check after upgrading:** `kubectl get pod -l app.kubernetes.io/component=server -o jsonpath='{.items[*].status.qosClass}'`
prints `Guaranteed`.
