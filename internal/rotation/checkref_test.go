package rotation

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// COMMUNITY-FIXES-3 item 4: CheckRef applies the same allowed_refs rule the executors apply
// at rotation time, and Manager.CheckRef reaches it through the containment wrapper.
func TestManagerCheckRef_AppliesAllowedRefsThroughContainment(t *testing.T) {
	m := NewManager([]Executor{
		NewPostgresExecutor("pg", "", []string{"app_"}),
		NewMySQLExecutor("my", "", nil),
		NewRedisExecutor("rd", "", []string{"svc"}),
	})

	require.NoError(t, m.CheckRef("pg", "app_svc"))

	err := m.CheckRef("pg", "postgres")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "allowed_refs")

	err = m.CheckRef("my", "anyone")
	require.Error(t, err, "no allowed_refs configured is fail-closed")
	assert.Contains(t, err.Error(), "no allowed_refs configured")

	require.Error(t, m.CheckRef("rd", "admin"))
	require.NoError(t, m.CheckRef("rd", "svc"))

	assert.NoError(t, m.CheckRef("nope", "x"), "an unregistered backend is the unknown-backend check's business")
}
