package http

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestEveryNotificationChannelRouteRequiresAlertsWrite: every route under
// /notification-channels in router.go, read or write, is gated on
// permAlertsWrite (ADR-110 F1). The population comes from the repo-wide route
// walk (extractAllRouterRoutes), the gate from permission_sweep_test.go's
// scanRouter, so a new channel route on system.read, on another permission or
// ungated fails here. AUTHZ-TAILS-1: GET .../retry-policy was on system.read,
// which every account holds, while the rest of the family was on alerts.write.
// Not seen: a gate added through a group-level r.Use(...) (scanRouter keys
// those as "USE ..." and none exist for this family today).
func TestEveryNotificationChannelRouteRequiresAlertsWrite(t *testing.T) {
	routerGoPath := filepath.Join(permissionSweepRepoRoot(t), "server", "http", "router.go")
	_, gates := scanRouter(t, routerGoPath)

	var routes []string
	for _, r := range extractAllRouterRoutes(t, routerGoPath) {
		if strings.HasPrefix(r.Path, "/api/v1/notification-channels") {
			routes = append(routes, r.Method+" "+r.Path)
		}
	}
	sort.Strings(routes)
	// Population tripwire: list, create, get, update, delete, retry-policy PUT and GET.
	if len(routes) < 7 {
		t.Fatalf("found %d /notification-channels routes in router.go (want >= 7): the walk no longer sees them, fix the scan: %v", len(routes), routes)
	}
	for _, key := range routes {
		g, ok := gates[key]
		switch {
		case !ok:
			t.Errorf("%s has no RequirePermission/RequireScopedPermission gate on a tracked permission; want permAlertsWrite", key)
		case g.perm != "permAlertsWrite":
			t.Errorf("%s is gated on %s (router.go:%d); every notification-channel route must require permAlertsWrite", key, g.perm, g.line)
		}
	}
}
