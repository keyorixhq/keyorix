### Fixed

- Tests: `TestSequenceWorldsAreReleased` (scripts/fuzzing/sdkdiff) no longer fails at random. A finished world can stay reachable for up to the router's request timeout through chi's stopped request timer, which the Go runtime keeps until its deadline; the guard now waits that long plus margin and still fails for a world that never goes. The last-used coalescer's stopped flush timer no longer keeps the core reachable after `StopLastUsed`.
