### Documentation

- Kubernetes: the pilot proof (6.5), pilot install and `scripts/k8s-e2e` README now state that J1 to J6 run nightly and that two server replicas were run on a kind cluster (install, cross-replica write and read, rolling restart, a killed replica and `helm upgrade` under writes, audit chain VALID); DEK rotation on Kubernetes is recorded as not proven. `multi-replica-secret.sh` gained the kill and upgrade phases and fixes to its PostgreSQL pod name, readiness wait, CA file mode and TOTP step handling.
