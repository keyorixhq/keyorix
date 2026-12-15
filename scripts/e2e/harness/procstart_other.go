//go:build e2e && unix && !linux && !darwin

package harness

// processStart: no start time on this OS. Registry entries then carry no identity, so a stale
// entry whose pid still exists is kept rather than killed on a guess.
func processStart(int) (string, bool) { return "", false }
