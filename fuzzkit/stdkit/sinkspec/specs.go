// Code generated from internal/fuzzutil/sinkspec/specs.go by TestStdkitMirror (internal/fuzzutil/stdkit_mirror_test.go); DO NOT EDIT.
// Edit the source and run: go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit
// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

package sinkspec

// PostgresText declares what a PostgreSQL text column accepts: valid UTF-8 and no
// NUL (SQLSTATE 22021 otherwise). It is declared from the documented server
// behaviour, never from an error message (KFZ-2026-179). SQLite stores both, so a
// harness that compares the two backends uses this spec to tell a PG-only refusal
// of an invalid payload (expected) from any other divergence (a finding).
func PostgresText() Spec {
	return Spec{
		Sink:             "postgres-text",
		RequireValidUTF8: true,
		Forbidden:        func(r rune) bool { return r == 0 },
	}
}
