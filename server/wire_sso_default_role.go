package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
)

// ssoDefaultRoleVerdict is the part of core the start-up check needs.
type ssoDefaultRoleVerdict interface {
	SSODefaultRoleIsAdminTier(ctx context.Context, roleName string) (bool, error)
}

// wireSSODefaultRoleRefusal is a core wiring step (coreWiringSteps in main.go).
// #6526: an SSO provider with auto_provision on and an administrator-tier
// default_role would make every account it creates an administrator, so the
// server does not start. cfg.Validate already refused the canonical admin role
// names; this step applies the full login-time verdict through the database, so
// a custom role that carries the admin-bypass flag or roles.assign is refused
// too. It runs before any listener starts and before SSO discovery.
func wireSSODefaultRoleRefusal(cw *coreWiring) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return ssoDefaultRoleRefusal(ctx, cw.core, cw.cfg.SSO)
}

// ssoDefaultRoleRefusal returns an error naming every auto-provisioning provider
// whose default_role core calls administrator-tier. Nothing is checked with
// sso.enabled false or auto_provision off, where default_role grants nothing. A
// failed lookup refuses start-up (fail closed): the check did not run.
func ssoDefaultRoleRefusal(ctx context.Context, roles ssoDefaultRoleVerdict, sso config.SSOConfig) error {
	if !sso.Enabled {
		return nil
	}
	var problems []string
	for _, p := range sso.Providers {
		if !p.AutoProvision {
			continue
		}
		role := strings.TrimSpace(p.DefaultRole)
		if role == "" {
			role = "system_viewer"
		}
		adminTier, err := roles.SSODefaultRoleIsAdminTier(ctx, role)
		if err != nil {
			return fmt.Errorf("sso provider %q: could not check whether default_role %s is an administrator-tier role, "+
				"so the server does not start: %w", p.Name, role, err)
		}
		if adminTier {
			problems = append(problems, config.SSODefaultRoleAdminTierProblem(p.Name, role))
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("sso: %s", strings.Join(problems, "; "))
	}
	return nil
}
