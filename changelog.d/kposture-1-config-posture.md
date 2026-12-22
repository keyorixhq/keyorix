### Testing

- Configuration posture oracle: a generator builds configurations from the real config structs (random key subsets, valid and invalid values, environment overrides, shipped samples as bases), loads and validates them, starts the router in-process and probes the documented posture properties by real requests (`docs/fuzzing/config-posture.md`). Includes an environment-form versus file-form differential for the secret variables and `${VAR}` fields, a fuzz target, and a planted-default red proof. Test code and docs only; no product change.
