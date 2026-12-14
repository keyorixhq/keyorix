package storage

import "errors"

// ErrStorageReadUnavailable is the one sentinel for "the store could not be reached
// or read right now; nothing was judged or applied, retry". It is declared here, not
// in internal/core, so a storage driver can make its own typed error match it with
// errors.Is without importing core: core.ErrStorageReadUnavailable is this same
// value, and the HTTP and gRPC mappers classify on it (server/errclass).
// Match with errors.Is, never by message text.
var ErrStorageReadUnavailable = errors.New("storage temporarily unavailable, please retry")
