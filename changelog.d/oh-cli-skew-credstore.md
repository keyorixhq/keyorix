### Testing

- FuzzSkewCheck now cross-checks the refuse decision against a regex/strconv semver reference (no parseSemver/less), FuzzCredstoreLoad checks that valid owner-only files load with their values; 9 oracle-health plants, all detected (symlink-allowed dropped as equivalent: noFollowFlag on open backstops it).
