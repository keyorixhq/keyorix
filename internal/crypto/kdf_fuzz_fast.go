//go:build keyorix_fuzz_fastkdf

package crypto

import (
	"fmt"
	"os"
	"testing"
)

// fuzzFastKDFBuild is true in a binary built with the tag (see kdf_fuzz_off.go).
const fuzzFastKDFBuild = true

// fuzzFastKEKIterations is the throwaway work factor of a fuzz binary built with
// the keyorix_fuzz_fastkdf tag. A KEK derived with it cannot unwrap any real
// deployment's DEK.
const fuzzFastKEKIterations = 64

// This file exists for fuzz binaries only. Targets that create and re-open key
// material in every input (backup/restore round trips, key lifecycle) spend
// nearly all their time in 600,000-round PBKDF2; they test the wrap/unwrap and
// recovery logic, not the KDF's cost. The tag must never reach a release build:
// TestFastKDFTagIsConfinedToFuzzTooling fails when it appears in a Makefile,
// Dockerfile, workflow, packaging or release config.
//
// That text guard cannot see a tag set outside the repo (GOFLAGS in a builder's
// environment, go install -tags, a distro recipe), so the file also fails closed
// on its own: a binary that is not a go test binary panics here, before main runs,
// instead of starting and persisting DEKs wrapped at 64 rounds.
// testing.Testing reads a linker-set flag and is valid during init.
// TestFastKDFTagRefusesNonTestBinary builds a tagged non-test binary and checks it.
// Known limitation: tests that pin the 600,000-round derivation (for example
// TestPasswordKeyProvider_DeterministicAndMatchesLegacyKDF) skip in this build.
func init() {
	if !testing.Testing() {
		panic("keyorix: built with keyorix_fuzz_fastkdf, which is for go test fuzz binaries only; refusing to start")
	}
	kekIterations = fuzzFastKEKIterations
	fmt.Fprintf(os.Stderr, "keyorix: built with keyorix_fuzz_fastkdf: KEK derivation uses %d PBKDF2 rounds, NOT %d. Fuzz binary only.\n",
		fuzzFastKEKIterations, PBKDF2Iterations)
}
