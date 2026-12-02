### Testing

- FuzzKEKRotationCrashConsistency no longer reports RETIRED-KEY LIVE when the old and new passphrase are the same HMAC-SHA256 key (trailing NULs, or a passphrase longer than 64 bytes and its SHA-256), which derive the same KEK for any salt.
