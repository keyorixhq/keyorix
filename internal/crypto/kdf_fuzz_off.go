//go:build !keyorix_fuzz_fastkdf

package crypto

// fuzzFastKDFBuild reports whether the fuzz-only fast KDF file is built in. It is
// false here, in every build a release can come from.
const fuzzFastKDFBuild = false
