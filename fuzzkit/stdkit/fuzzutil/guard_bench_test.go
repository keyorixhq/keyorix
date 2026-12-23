// Code generated from internal/fuzzutil/guard_bench_test.go by TestStdkitMirror (internal/fuzzutil/stdkit_mirror_test.go); DO NOT EDIT.
// Edit the source and run: go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit
// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

package fuzzutil

import "testing"

var benchSink int

// pureFn stands in for a cheap pure function under fuzz: the benchmark measures
// Guard's per-call overhead, so fn must be nearly free.
func pureFn() { benchSink++ }

func BenchmarkGuard(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		Guard(b.Fatalf, "bench", pureFn)
	}
}

func BenchmarkGuardParallel(b *testing.B) {
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			Guard(b.Fatalf, "bench", func() {})
		}
	})
}
