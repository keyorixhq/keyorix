package dynamic

import "github.com/keyorixhq/keyorix/internal/core/dsn"

// ErrRevokeUnconfirmed marks a Revoke whose "already gone" answer (a Kubernetes 404 on
// the bound-Secret DELETE, a MongoDB UserNotFound) could not be confirmed as the real
// API's or database's answer (issue #5597). The credential may still be live, so the
// caller must not stamp the lease revoked: it stays unrevoked and the next sweep
// retries. errors.Is(err, ErrRevokeUnconfirmed) tells it apart from a plain failure.
var ErrRevokeUnconfirmed = dsn.ErrRevokeUnconfirmed
