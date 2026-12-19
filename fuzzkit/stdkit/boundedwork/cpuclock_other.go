// Code generated from internal/fuzzutil/boundedwork/cpuclock_other.go by TestStdkitMirror (internal/fuzzutil/stdkit_mirror_test.go); DO NOT EDIT.
// Edit the source and run: go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit
// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

//go:build !(linux || darwin)

package boundedwork

// processCPUNanos is unavailable here; measure falls back to best-of-N wall
// time for the time arm (see cpuclock_unix.go for why CPU time is preferred).
func processCPUNanos() (nanos int64, ok bool) { return 0, false }
