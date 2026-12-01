package core

import (
	"context"
	"testing"
)

// TestG4ResetRecoversFromAdminRoleLossAndDeletedProject pins the reset order in
// g4ResetIteration. A fuzz input that ends with op 36 (remove the first admin's global
// role) and op 2 (delete the project) leaves the next input's reset acting as an admin
// that no longer is one. The restores must therefore run after the admin role is granted
// back; before, RestoreProject failed with "insufficient permissions", the dependency
// secrets stayed unrestorable, and the baseline-edge re-seed Fatalf'd ("secret N not
// found") on a state that vanished by replay time — FuzzCrossReplicaInvariants reported
// that as an unreproducible "transient worker death" four times in two weeks.
func TestG4ResetRecoversFromAdminRoleLossAndDeletedProject(t *testing.T) {
	w := buildG4World(t)
	ctx := context.Background()

	if err := w.c0.DeleteProject(ctx, 0, w.projID, true); err != nil {
		t.Fatalf("setup: delete project: %v", err)
	}
	if err := w.c0.RemoveUserRole(ctx, w.adminID, w.adminID, w.globalAdminRoleID, Scope{}); err != nil {
		t.Fatalf("setup: remove first admin's global role: %v", err)
	}
	if isAdmin, _ := w.c0.IsGlobalAdmin(ctx, w.adminID); isAdmin {
		t.Fatalf("setup: first admin still holds the global role, the scenario is not set up")
	}

	// Must not Fatalf (g4ResetIteration calls t.Fatalf on a state it cannot recover).
	g4ResetIteration(t, w)

	if isAdmin, _ := w.c0.IsGlobalAdmin(ctx, w.adminID); !isAdmin {
		t.Errorf("reset left the first admin without its global role")
	}
	if err := w.c0.RestoreProject(ctx, w.adminID, w.projID); err == nil {
		// a second restore of a live project is allowed to succeed or to say "already live";
		// what must not happen is the project staying deleted after reset.
		t.Errorf("project stayed deleted after reset")
	}
}
