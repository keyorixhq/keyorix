package core

import (
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// bareCoreForTest replaces the &KeyorixCore{storage: s, now: f} literal that
// scripts/refactor/coretestseam rewrites (ADR-121 seam step), through exported
// API only. NewKeyorixCore's defaults differ from the literal's zero values in
// passwordPolicy (reset here to the literal's zero policy), maxSecretSize
// (checkSecretSize treats 0 as the same default) and a non-nil auditStream (no
// subscriber, no effect). A nil now keeps time.Now where the literal had a nil
// clock. internal/core/coretests carries a copy; delete this one when
// `rg -l bareCoreForTest internal/core/*_test.go` lists only this file.
func bareCoreForTest(s storage.Storage, now func() time.Time) *KeyorixCore {
	c := NewKeyorixCore(s)
	c.SetPasswordPolicy(PasswordPolicy{})
	if now != nil {
		c.SetClockForTesting(now)
	}
	return c
}
