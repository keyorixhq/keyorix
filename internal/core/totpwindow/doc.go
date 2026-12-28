// Package totpwindow holds internal/core's TOTP verification window: ValidateStep,
// the check of a typed code against the steps -1, 0 and +1 of a clock reading, and
// the step length it uses. It performs no I/O and reads no process state; the
// clock is a parameter.
//
// It exists so the window can be fuzzed cheaply. Go's fuzzer tracks coverage over
// every package the test binary links, and each input costs several passes over
// that coverage map. A fuzz target in package core links the whole product
// (storage, connectors, SSO); the same target here links the standard library and
// the TOTP library (see internal/auditverify/anchorbundle/doc.go and
// internal/core/rules/doc.go for the same move elsewhere in this codebase).
//
// Rules for this package:
//   - It must stay a leaf: it may import the standard library and the TOTP
//     library, nothing else from this module. TestTOTPWindowStaysALeaf enforces this.
//   - core's validateTOTPStep calls ValidateStep after its FIPS refusal; no second
//     copy of the window exists. core's totpPeriod is this package's Period.
package totpwindow
