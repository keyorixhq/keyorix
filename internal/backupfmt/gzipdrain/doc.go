// Package gzipdrain holds internal/backupfmt's gzip tail drain: DrainGzip, which
// reads a gzip stream to EOF under a byte cap so compress/gzip verifies the CRC-32
// and length, and CapPlusOne, the bound it (and backupfmt's tar readers) read
// under. It does no I/O of its own beyond reading the reader it is handed.
//
// It exists so the cap arithmetic can be fuzzed cheaply. Go's fuzzer tracks
// coverage over every package the test binary links, and each input costs several
// passes over that coverage map. A fuzz target in package backupfmt links the
// archive format's whole dependency tree; the same target here links the standard
// library (see internal/auditverify/anchorbundle/doc.go and internal/core/rules/doc.go
// for the same move elsewhere in this codebase).
//
// Rules for this package:
//   - It must stay a leaf: it may import only the standard library, nothing
//     else from this module. TestGzipDrainStaysALeaf enforces this.
//   - Package backupfmt keeps its API: DrainGzip and the unexported capPlusOne are
//     thin wrappers over the functions here, so callers (including server/admin's
//     v1 reader) do not change and no second copy exists.
package gzipdrain
