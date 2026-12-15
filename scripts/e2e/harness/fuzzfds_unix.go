//go:build e2e && unix

package harness

import "syscall"

// closeFuzzFDsOnExec marks fds 3, 4 and 5 close-on-exec in this process.
//
// A `go test -fuzz` worker receives its coordinator pipes (fuzz_in, fuzz_out) and the
// shared-memory file as inherited fds 3, 4 and 5 (internal/fuzz getWorkerComm) and wraps
// them with os.NewFile, which does not set close-on-exec. Every server this harness
// then execs inherits them. When the worker dies mid-iteration the coordinator waits for
// EOF on fuzz_out, but the still-running server holds its write end open, so the fuzz run
// hangs for as long as the server lives instead of reporting the dead worker (#5302).
// Setting the flag changes nothing for the worker itself, and a no-op on an fd that is not
// open or already close-on-exec (every fd Go opens itself is), so it is safe to run
// outside a fuzz worker.
func closeFuzzFDsOnExec() {
	for fd := 3; fd <= 5; fd++ {
		syscall.CloseOnExec(fd)
	}
}
