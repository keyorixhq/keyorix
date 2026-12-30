package encryption

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestErrLegacyServiceAccountTables_Text keeps legacyTablesRefusal (matched as
// text by legacy_service_accounts_test.go) equal to the sentinel, and the
// refusal wrapping it.
func TestErrLegacyServiceAccountTables_Text(t *testing.T) {
	require.Equal(t, legacyTablesRefusal, ErrLegacyServiceAccountTables.Error())
	db := newTestDB(t)
	require.NoError(t, db.Exec("CREATE TABLE api_tokens (id integer primary key)").Error)
	require.ErrorIs(t, refuseLegacyServiceAccountTables(db, "rotate the DEK"), ErrLegacyServiceAccountTables)
}
