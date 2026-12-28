package gzipdrain

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"math"
)

// CapPlusOne is the bound for a reader that must notice one byte past limit.
// It saturates at MaxInt64: limit+1 would wrap negative there, and
// io.LimitReader treats a negative bound as "read nothing" (#5844).
func CapPlusOne(limit int64) int64 {
	if limit < math.MaxInt64 {
		return limit + 1
	}
	return limit
}

// DrainGzip reads gz to EOF, discarding at most limit bytes, and refuses a
// stream whose gzip checksum or framing is damaged (gzip.ErrChecksum,
// gzip.ErrHeader, a truncated stream) or that keeps inflating past limit.
// Every archive reader calls it after its last tar entry (server/admin's v1
// reader shares it), since archive/tar never reads entry padding or anything
// past the end-of-archive marker.
func DrainGzip(gz *gzip.Reader, limit int64) error {
	n, err := io.Copy(io.Discard, io.LimitReader(gz, CapPlusOne(limit)))
	switch {
	case err != nil && errors.Is(err, gzip.ErrChecksum):
		return fmt.Errorf("archive gzip checksum mismatch -- the archive is corrupted or has been tampered with: %w", err)
	case err != nil:
		return fmt.Errorf("archive gzip stream is damaged after the last tar entry: %w", err)
	case n > limit:
		return fmt.Errorf("archive has more than %d bytes of data after the tar end-of-archive marker -- restore refuses it", limit)
	}
	return nil
}
