//go:build e2e && !unix

package harness

// closeFuzzFDsOnExec is a no-op where fuzz workers do not pass fds 3-5 (see fuzzfds_unix.go).
func closeFuzzFDsOnExec() {}
