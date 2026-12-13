package admin

import (
	"bufio"
	"os"
	"sync"
)

// One buffered reader per process over os.Stdin. A bufio reader reads ahead, so a
// reader built per prompt loses whatever the previous one buffered when input is
// piped and several prompts read in turn (#3448, #4126, #4179). Every stdin read in
// this package goes through readStdinLine; stdin_bufio_guard_test.go fails on a
// direct bufio reader over os.Stdin in the files it lists.
var (
	stdinMu  sync.Mutex
	stdinSrc *os.File
	stdinRd  *bufio.Reader
)

// readStdinLine reads up to and including the next newline from the process's
// shared stdin reader, with the semantics of bufio.Reader.ReadString('\n'): at end
// of input it returns the partial line (possibly empty) and the error.
//
// The reader is rebuilt when os.Stdin is a different file than the one it was built
// over (tests swap os.Stdin for a pipe or a file); in production os.Stdin never
// changes, so there is exactly one reader.
func readStdinLine() (string, error) {
	stdinMu.Lock()
	defer stdinMu.Unlock()
	return sharedStdinReader().ReadString('\n')
}

// readStdinLineInto is readStdinLine for a secret: it appends the next line,
// newline included, to dst without ever growing dst past cap(dst) (a grown slice
// leaves an unwiped copy behind), and wipes the shared reader's own buffered copy
// of every byte it consumed. A line longer than the room left in dst is cut at
// cap(dst) and the rest of it is left unread. At end of input it returns what it
// read and the error, like readStdinLine.
func readStdinLineInto(dst []byte) ([]byte, error) {
	stdinMu.Lock()
	defer stdinMu.Unlock()
	rd := sharedStdinReader()
	for {
		chunk, err := rd.ReadSlice('\n')
		n := min(len(chunk), cap(dst)-len(dst))
		dst = append(dst, chunk[:n]...)
		clear(chunk)
		if err != bufio.ErrBufferFull || len(dst) == cap(dst) {
			if err == bufio.ErrBufferFull {
				err = nil
			}
			return dst, err
		}
	}
}

// sharedStdinReader returns the process's stdin reader; the caller holds stdinMu.
func sharedStdinReader() *bufio.Reader {
	if stdinRd == nil || stdinSrc != os.Stdin {
		stdinSrc, stdinRd = os.Stdin, bufio.NewReader(os.Stdin)
	}
	return stdinRd
}
