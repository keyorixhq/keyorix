### Testing

- `keyorix doctor` now has a test that a pre-release CLI (`1.2.0-rc.1`) fails the version check against a `minimum_cli_version` of `1.2.0` (and of a later pre-release), while the final and later builds pass; this pins the SemVer 2.0.0 precedence already used by the CLI skew check.
- `pkg/releasever` gains `FuzzParse`: the shared release-version parser never panics, anything it accepts reparses to an equal version, and `Compare` stays reflexive and antisymmetric.
