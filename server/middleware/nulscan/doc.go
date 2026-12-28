// Package nulscan holds server/middleware's JSON-body NUL scan: JSONHasNUL, the
// byte scan RejectNULInput runs over a request body. It performs no I/O.
//
// It exists so the scan can be fuzzed cheaply. Go's fuzzer tracks coverage over
// every package the test binary links, and each input costs several passes over
// that coverage map. A fuzz target in package middleware links middleware's whole
// dependency tree (core, storage, auth caches); the same target here links only
// the standard library (see internal/auditverify/anchorbundle/doc.go and
// internal/core/rules/doc.go for the same move elsewhere in this codebase).
//
// Rules for this package:
//   - It must stay a leaf: it may import only the standard library, nothing
//     else from this module. TestNULScanStaysALeaf enforces this.
//   - The function moved without a change to its body; middleware's
//     RejectNULInput calls it, and no second copy exists.
package nulscan
