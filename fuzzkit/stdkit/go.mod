// Fuzz helpers for Go with no Keyorix dependency: oracles (bounded work, cost,
// taint, canary leaks), a deterministic scheduler, a panic/hang guard, and a
// dictionary decoder + generator for the native engine. The only dependency is
// golang.org/x/sys (the per-process CPU clock of boundedwork), pinned to the
// root module's version. Most packages are generated copies of Keyorix
// sources; see README.md. Build and test with GOWORK=off.
module github.com/keyorixhq/keyorix/fuzzkit/stdkit

go 1.27

require golang.org/x/sys v0.50.0
