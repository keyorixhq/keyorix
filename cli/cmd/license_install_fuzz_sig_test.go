package cmd

import (
	"os/signal"
	"syscall"
)

// ignoreSIGXFSZ / restoreSIGXFSZ let TestWriteLicenseFile_KnownTruncatesOnWriteFailure hit
// EFBIG from a write instead of being killed by the file-size signal.
func ignoreSIGXFSZ()  { signal.Ignore(syscall.SIGXFSZ) }
func restoreSIGXFSZ() { signal.Reset(syscall.SIGXFSZ) }
