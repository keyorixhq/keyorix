package http

import "time"

// agentTokenExpiry is a lifetime an `agent` identity's token may have: core
// refuses one that never expires or outlives 90 days (INFOSEC-MCP-AUDIT-1).
func agentTokenExpiry() *time.Time {
	t := time.Now().UTC().Add(24 * time.Hour)
	return &t
}
