### Testing

- `pkg/releasever` gains `FuzzParse`: the shared release-version parser never panics, anything it accepts reparses to an equal version, and `Compare` stays reflexive and antisymmetric.
