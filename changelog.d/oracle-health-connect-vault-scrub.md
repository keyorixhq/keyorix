### Testing

- Added oracle-health planted-defect entries for the connect error-body scrub (status passthrough, Content-Length, Content-Encoding, Content-Type), the Vault transport call site and Vault response handling (non-200, token echo, KV v2 payload). FuzzVaultConnectorResponse now checks the returned value against the payload and seeds 2xx non-200 statuses.
