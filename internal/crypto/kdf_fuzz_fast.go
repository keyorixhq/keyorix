//go:build keyorix_fuzz_fastkdf

package crypto

import (
	"fmt"
	"os"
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
func init() {
	kekIterations = fuzzFastKEKIterations
	fmt.Fprintf(os.Stderr, "keyorix: built with keyorix_fuzz_fastkdf: KEK derivation uses %d PBKDF2 rounds, NOT %d. Fuzz binary only.\n",
		fuzzFastKEKIterations, PBKDF2Iterations)
}
