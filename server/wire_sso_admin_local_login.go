package main

import (
	"context"
	"log"
	"time"

	"github.com/keyorixhq/keyorix/internal/core"
)

// wireSSOAdminLocalLoginNotice is a core wiring step (coreWiringSteps in
// main.go). JIT-OFFB-LOCAL-LOGIN-1 (NA-3 b): an SSO-linked account has no local
// login path, except a global administrator, which keeps it as the break-glass
// for an IdP outage. This names those administrators so an operator knows whom
// an IdP disable does not stop. Read-only and best-effort: it never blocks
// startup.
func wireSSOAdminLocalLoginNotice(cw *coreWiring) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admins, err := cw.core.ListSSOAdminsWithLocalLogin(ctx)
	if err != nil {
		log.Printf("SSO administrator local sign-in check: %v (continuing; the check did not run)", err)
		return nil
	}
	if w := core.SSOAdminLocalLoginWarning(admins); w != "" {
		log.Print(w)
	}
	return nil
}
