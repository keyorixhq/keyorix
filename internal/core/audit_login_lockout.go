package core

import (
	"context"
	"fmt"
	"log"
)

// LogAuthLockoutUnavailable writes the auth.login_error event (Success=false)
// for a password login denied by ErrLoginLockoutUnavailable: the account's
// lockout state could not be read (the lock re-check after a correct password)
// or written (counting a wrong one). The detail names no verdict, so the row is
// the same whichever side of the compare the request was on: LogAuthError's
// "AFTER the password matched" would mark the correct one, auth.login_failed the
// wrong one (LOGIN-LOCK-PANIC-1). The server log keeps the cause.
func (c *KeyorixCore) LogAuthLockoutUnavailable(ctx context.Context, username, ip string, err error) {
	log.Printf("SECURITY: auth.login_error: login for username %q denied, the account's lockout state could not be read or written: %v", username, err)
	c.writeAuditEventFailed(ctx, "auth.login_error", nil, nil, ip,
		fmt.Sprintf("Login for username %s denied by a storage error on the account's lockout state, after the password was checked", username))
}
