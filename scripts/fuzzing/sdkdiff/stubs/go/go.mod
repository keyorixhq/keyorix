module sdkdiff-stub-go

go 1.26.2

require github.com/keyorixhq/keyorix-sdks/go v0.0.0

// The harness builds with -modfile pointing at a temporary copy of this file
// whose replace directive names the real checkout; this placeholder only
// keeps the directory a valid module (and out of the keyorix module).
replace github.com/keyorixhq/keyorix-sdks/go => ../../../../../../keyorix-sdks/go
