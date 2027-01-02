package core

import (
	"context"
	"fmt"
)

// ProjectListUserEmails returns the email of each user id in userIDs, for the
// project's memberships list (GET /projects/{id}/memberships), which otherwise
// shows user ids only.
//
// Emails are shown only when the caller holds users.read at the project's scope,
// the gate of GET /projects/{id}/members: a caller below that gets a nil map (the
// list omits the field; it is not an error). The route gate already requires the
// same permission; it is decided here as well so the answer does not depend on the
// route wiring (INV-CORE-route-gates-decided-in-core). A caller with no principal
// id (no request identity) gets nil.
//
// One batched storage lookup for all ids (INV-CORE-list-views-resolve-names-in-batches),
// never one query per row. A user with no live row is absent from the map. Fails
// closed: an authorization or lookup error is returned, never a partial answer.
func (c *KeyorixCore) ProjectListUserEmails(ctx context.Context, actorType string, principalID, projectID uint, userIDs []uint) (map[uint]string, error) {
	if principalID == 0 || len(userIDs) == 0 {
		return nil, nil
	}
	allowed, err := c.AuthorizePrincipal(ctx, actorType, principalID, permUsersRead, Scope{ProjectID: projectID})
	if err != nil {
		return nil, fmt.Errorf("project list emails: authorize: %w", err)
	}
	if !allowed {
		return nil, nil
	}
	briefs, err := c.storage.GetUserBriefsByIDs(ctx, userIDs)
	if err != nil {
		return nil, fmt.Errorf("project list emails: load users: %w", err)
	}
	emails := make(map[uint]string, len(briefs))
	for id, b := range briefs {
		emails[id] = b.Email
	}
	return emails, nil
}
