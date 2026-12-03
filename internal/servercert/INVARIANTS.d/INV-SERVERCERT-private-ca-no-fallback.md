- **INV-SERVERCERT-private-ca-no-fallback** Under `server.certificates.source: private-ca` both
  listeners serve only the source registered with `UsePrivateCA` (internal/privateca); with none
  registered `ListenerCertificate` returns an error, never the listener's own
  `cert_file`/`key_file`. `auto_cert` with private-ca is refused (config `validatePrivateCAListeners`
  and here), and posture/diagnose (`Inspect`, `ServedFiles`) judge no file for it. Guard:
  `internal/servercert` `TestListenerCertificate_PrivateCA`, `TestInspect_SourcesNotServedFromTheBlock`;
  `internal/config` `TestValidatePrivateCAListeners`.
