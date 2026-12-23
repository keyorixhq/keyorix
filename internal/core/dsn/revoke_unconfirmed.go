package dsn

import "errors"

// ErrRevokeUnconfirmed marks a dynamic-secret Revoke whose "already gone" answer (a
// Kubernetes 404 on the bound-Secret DELETE, a MongoDB UserNotFound) could not be
// confirmed as the real API's or database's answer (issue #5597). It lives here, next
// to ForbiddenOptionError, because internal/core may not import internal/dynamic;
// dynamic.ErrRevokeUnconfirmed is the same value. The credential may still be live, so
// the caller must not stamp the lease revoked: it stays unrevoked and is retried.
var ErrRevokeUnconfirmed = errors.New("revocation unconfirmed")
