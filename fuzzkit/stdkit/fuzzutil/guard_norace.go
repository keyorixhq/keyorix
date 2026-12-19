// Code generated from internal/fuzzutil/guard_norace.go by TestStdkitMirror (internal/fuzzutil/stdkit_mirror_test.go); DO NOT EDIT.
// Edit the source and run: go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit
// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

//go:build !race

package fuzzutil

// Without the race detector the native GuardTimeout applies unchanged (3s).
const guardTimeoutScale = 1
