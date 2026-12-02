### Testing

- 4 oracle-health plants for FuzzDSNTLSSettings_NeverMissesPgxVerification and FuzzEffectiveSSLMode_NeverMissesPgxPlaintext (verify-ca, connection service, userinfo '?', keyword duplicate key), all detected; the ssl=true alias plant was dropped as equivalent (ignoring it only reads a weaker mode, the safe direction).
