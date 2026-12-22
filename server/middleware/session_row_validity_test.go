package middleware

// #5786 / #5785 at the REST edge, over the auth-cache differential world (real
// factory storage, real core, real Authentication middleware).
//
// The victim holds no role after resetIteration, so a session that authenticates
// answers 403 from the probe and a refused one answers 401 from the middleware.

import (
	"context"
	"net/http"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func acLoginVictim(t *testing.T, w *acWorld) (token string, sessionID uint) {
	t.Helper()
	w.resetIteration(t)
	sess, _, err := w.c.Login(context.Background(), &core.LoginRequest{Username: w.victimUser, Password: acdInitialPassword})
	if err != nil || sess == nil {
		t.Fatalf("login: %v", err)
	}
	return sess.SessionToken, sess.ID
}

func TestAuthentication_SessionWithNullExpiry_Is401OnMissAndHit(t *testing.T) {
	w := acBuildWorld(t)
	tok, sid := acLoginVictim(t, w)

	// Control, and it seeds the positive cache entry the hit below is served from.
	if got := acDoRequest(w.handler, tok, acNextIP()); got != http.StatusForbidden {
		t.Fatalf("control: a live session without a role must authenticate (403 from the probe), got %d", got)
	}
	if positive, _ := acCachedPositive(tok); !positive {
		t.Fatal("control: the live session must have a positive cache entry, or the hit below proves nothing")
	}

	// Through Save so Session.BeforeSave runs; it leaves a nil ExpiresAt NULL.
	var row models.Session
	if err := w.db.First(&row, sid).Error; err != nil {
		t.Fatalf("read session: %v", err)
	}
	row.ExpiresAt = nil
	if err := w.db.Save(&row).Error; err != nil {
		t.Fatalf("null expires_at: %v", err)
	}
	if got := acDoRequest(w.handler, tok, acNextIP()); got != http.StatusUnauthorized {
		t.Fatalf("cache hit: a session row with no expires_at must be refused 401, got %d", got)
	}
	acForceCacheMiss(tok)
	if got := acDoRequest(w.handler, tok, acNextIP()); got != http.StatusUnauthorized {
		t.Fatalf("cache miss: a session row with no expires_at must be refused 401, got %d", got)
	}
}

func TestAuthentication_CachedSessionRowOfAnotherUser_Is401(t *testing.T) {
	w := acBuildWorld(t)
	tok, sid := acLoginVictim(t, w)

	if got := acDoRequest(w.handler, tok, acNextIP()); got != http.StatusForbidden {
		t.Fatalf("control: a live session without a role must authenticate (403 from the probe), got %d", got)
	}
	if positive, _ := acCachedPositive(tok); !positive {
		t.Fatal("control: the live session must have a positive cache entry, or the hit below proves nothing")
	}

	// The row now belongs to the admin; the cached entry still names the victim.
	if err := w.db.Model(&models.Session{}).Where("id = ?", sid).Update("user_id", w.adminID).Error; err != nil {
		t.Fatalf("move session row: %v", err)
	}
	if got := acDoRequest(w.handler, tok, acNextIP()); got != http.StatusUnauthorized {
		t.Fatalf("cache hit: a session row owned by another user must not serve the cached user, want 401, got %d", got)
	}
}
