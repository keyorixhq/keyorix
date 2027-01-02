//go:build !linux

package sqliteintegrity

// AvailableMemory is not read outside Linux (the supported server platform);
// callers treat the answer as unknown and pre-read.
func AvailableMemory() (free uint64, source string, ok bool) {
	return 0, "", false
}
