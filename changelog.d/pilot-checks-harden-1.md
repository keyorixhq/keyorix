### Security

- `scripts/check-security-txt-live.sh` refuses a URL with userinfo (`http://127.0.0.1:1@host/x` no longer passes the loopback rule), caps the download at 64 KiB, and strips control characters from the `Location` and `Content-Type` values it prints; `scripts/k8s-e2e/run.sh` rejects a bad `KEYORIX_K8S_E2E_ONLY` before creating the kind cluster, and its pre-J7 namespace removal has a 180 s timeout and reports a namespace that was not removed instead of hiding the error.
