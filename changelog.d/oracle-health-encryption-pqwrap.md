### Testing

- Oracle-health suite: 3 planted-defect entries (unwrapKey error ignored, wrapKey ignores KEK, keyset MAC unchecked). FuzzOpenKeyFile now replays single-byte-damage seeds and checks MAC and KCV of every accepted keyset.
