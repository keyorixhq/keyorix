### Testing

- The revocation oracle (`FuzzRevokeOracleSequence`) resets the per-address failed-token budget before every HTTP probe, so a probe round with many dead credentials no longer reports a 429 as a refused live session.
