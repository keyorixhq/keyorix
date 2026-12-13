package core

import (
	"context"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// AUDIT-OUTAGE-LEGALHOLD-1 (ask audit-outage-policy-1-legal-hold-place (a)): placing
// a legal hold is owed, so it runs the whole owed matrix of
// TestRevocationAudit_EffectCommitsAndRowIsOwedNeverLost (audit error, panic, crash,
// pending-record failure). prepare releases any active hold directly, not through
// the fail-closed LiftLegalHold, so every case starts with no hold in effect.
func init() {
	registerRevKind(revKind{
		name: "place-legal-hold",
		prepare: func(w *satWorld) any {
			require.NoError(w.t, w.db.Model(&models.LegalHold{}).Where("released = ?", false).Update("released", true).Error)
			return nil
		},
		mutate: func(w *satWorld, c *KeyorixCore, _ any) error {
			_, err := c.PlaceLegalHold(context.Background(), w.f.adminID, "litigation hold")
			return err
		},
	})
}
