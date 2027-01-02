package sqliteintegrity

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// preReadBuffer is the one buffer a pre-read uses: memory does not grow with
// the file.
const preReadBuffer = 1 << 20

// PreRead reads path and its -wal from start to end and throws the bytes
// away, so the check that follows finds the file in the page cache. On a
// spinning disk integrity_check over a cold 114 MB file took 52 to 62 s of
// random reads; a 2.4 s sequential read first brought the check itself down to
// about 1 s, and shortened the read transaction a busy server has to wait out.
// It returns the number of bytes read.
func PreRead(ctx context.Context, path string) (int64, error) {
	buf := make([]byte, preReadBuffer)
	var total int64
	for _, p := range []string{path, path + "-wal"} {
		n, err := readAll(ctx, p, buf)
		total += n
		if err != nil {
			if p != path && errors.Is(err, fs.ErrNotExist) {
				continue // no WAL beside the file
			}
			return total, err
		}
	}
	return total, nil
}

func readAll(ctx context.Context, path string, buf []byte) (int64, error) {
	f, err := os.Open(path) // #nosec G304 -- the configured database file
	if err != nil {
		return 0, err
	}
	defer f.Close() //nolint:errcheck
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, err := f.Read(buf)
		total += int64(n)
		if errors.Is(err, io.EOF) {
			return total, nil
		}
		if err != nil {
			return total, fmt.Errorf("read %s: %w", path, err)
		}
	}
}

// PreReadDecision says whether to pre-read a database of fileBytes (main file
// plus -wal) and why, in a form fit for a log line. A file larger than the
// memory that is free would push its own first pages out of the cache before
// the check reaches them, so the pre-read is skipped then. When free memory
// cannot be read on this platform the pre-read is done: the page cache gives
// the memory back under pressure.
func PreReadDecision(fileBytes int64) (bool, string) {
	free, source, ok := AvailableMemory()
	if !ok {
		return true, fmt.Sprintf("reading the file first (%s; free memory unknown on this platform)", FormatBytes(fileBytes))
	}
	if uint64(fileBytes) > free { // #nosec G115 -- a file size is never negative
		return false, fmt.Sprintf("not reading the file first: it is %s and only %s of memory is free (%s), so it would not stay cached",
			FormatBytes(fileBytes), FormatBytes(int64(free)), source) // #nosec G115 -- memory sizes fit in int64
	}
	return true, fmt.Sprintf("reading the file first (%s, %s of memory free)", FormatBytes(fileBytes), FormatBytes(int64(free))) // #nosec G115
}

// DatabaseBytes is the size of path plus its -wal (0 for a missing -wal).
func DatabaseBytes(path string) (int64, error) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	n := st.Size()
	if wal, err := os.Stat(path + "-wal"); err == nil {
		n += wal.Size()
	}
	return n, nil
}

// FormatBytes prints n as B, KB, MB or GB (powers of 1024, one decimal).
func FormatBytes(n int64) string {
	const k = 1024
	switch {
	case n >= k*k*k:
		return fmt.Sprintf("%.1f GB", float64(n)/(k*k*k))
	case n >= k*k:
		return fmt.Sprintf("%.1f MB", float64(n)/(k*k))
	case n >= k:
		return fmt.Sprintf("%.1f KB", float64(n)/k)
	}
	return fmt.Sprintf("%d B", n)
}
