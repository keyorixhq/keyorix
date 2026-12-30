package dsn

import "errors"

// ErrRevokeAccessDenied marks a dynamic-secret Revoke that the target refused because
// the admin role lacks the privilege to clean the issued role up (issue #6124: on
// PostgreSQL 16 or later a CREATEROLE admin has ADMIN on a role it created but neither
// INHERIT nor SET, so DROP OWNED BY and DROP ROLE are refused). It lives here, next to
// ErrRevokeUnconfirmed, because internal/core may not import internal/dynamic. The
// credential is still live: the caller records a revoke_failed lease whose reason says so.
var ErrRevokeAccessDenied = errors.New("revoke refused: the admin role lacks the privilege to drop the role")
