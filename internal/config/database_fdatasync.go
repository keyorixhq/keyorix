package config

// DefaultFdatasync is storage.database.fdatasync when the key is absent:
// SQLite commits with fdatasync(2) where the driver supports it (ADR-112
// amendment 2026-12-31, power-cut evidence in docs/CONFIGURATION.md
// "Committing with fdatasync").
const DefaultFdatasync = true

// EffectiveFdatasync is the value storage start-up acts on: the operator's
// setting when the key is present, DefaultFdatasync when it is absent. Every
// caller that builds a Config without the loader (admin commands, tests,
// scripts) gets the same answer, because absent means nil here, not false.
func (d *DatabaseConfig) EffectiveFdatasync() bool {
	if d.Fdatasync == nil {
		return DefaultFdatasync
	}
	return *d.Fdatasync
}

// FdatasyncExplicit reports whether the operator set
// storage.database.fdatasync (to either value). Storage start-up warns about a
// platform that cannot honour fdatasync only when this is true, so the default
// stays silent on macOS and Windows.
func (d *DatabaseConfig) FdatasyncExplicit() bool {
	return d.Fdatasync != nil
}
