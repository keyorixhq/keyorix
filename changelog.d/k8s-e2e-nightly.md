### Testing

- A nightly workflow now runs `make k8s-e2e` (kind cluster, Helm chart, operator, keyorix-k8s-sync agent, External Secrets Operator). It was a manual target before and could fail unnoticed. Failures open, update and close one GitHub issue, like the other nightly workflows.
