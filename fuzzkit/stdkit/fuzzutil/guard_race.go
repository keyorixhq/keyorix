// Code generated from internal/fuzzutil/guard_race.go by TestStdkitMirror (internal/fuzzutil/stdkit_mirror_test.go); DO NOT EDIT.
// Edit the source and run: go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit
// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

//go:build race

package fuzzutil

// guardTimeoutScale multiplies GuardTimeout when built with the race detector.
// -race instruments every memory access and slows execution ~10-20x, so a normal
// input can exceed the native 3s budget purely from detector overhead. Scaling the
// budget up avoids that false "hang" while still catching a genuine hang (which
// exceeds even the scaled budget); the rig's MemoryMax still bounds runaway
// allocation regardless.
const guardTimeoutScale = 20
