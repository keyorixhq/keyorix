// Package tamperbind holds a test-only oracle that damages stored, protected
// data (secret-value ciphertext, its metadata, the columns the ciphertext is
// bound to, audit rows and audit checkpoints) and then drives the real read
// paths. See docs/fuzzing/tamper-binding.md for the artefact table, the oracle
// and what it does not verify.
package tamperbind
