### Testing

- Vault, AWS Secrets Manager and Azure Key Vault hostile-endpoint fuzzers: seed sweeps over the mount-info and token-lookup routes, a SecretBinary body variant for AWS, stricter decoders (mount path, version strings, negative ttl), and nine oracle-health plants that all fail the oracle.
