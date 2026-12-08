# `internal/faultstorage/faulty_storage_generated.go` conflicts

Moved verbatim from CLAUDE.md, section "`internal/faultstorage/faulty_storage_generated.go` conflicts".

It is generated: **on a merge conflict take main's version, then run
`go generate ./internal/faultstorage/...` (genfaultystorage) — never hand-merge it.**
`TestFaultyStorageGenerated_IsFresh` (default `go test`, so CI) fails on any drift.
`.gitattributes` marks it `linguist-generated=true merge=ours`.
