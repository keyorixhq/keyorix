// Package fixture hosts rendered drafts while the compile test vets them under
// the sastemitdraft tag. It is never built by ./... (testdata).
package fixture

// Decode stands in for the function a draft points at.
func Decode(b []byte) int { return len(b) }
