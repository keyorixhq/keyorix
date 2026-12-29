// create_ops_pg_savepoint_test.go — PostgreSQL-only: proves, through the REAL production
// code path (not the synthetic raw-SQL harness in
// internal/storage/store/local_transaction_pg_savepoint_test.go), how a genuinely failing
// SQL statement inside a create's transaction ends on PostgreSQL.
//
// Both tests force a real statement failure (a CHECK constraint that always evaluates
// false) on the table the step writes to — not faultstorage's synthetic fault injection,
// which never reaches the database at all (KindError) or lets the real call genuinely
// succeed (KindEffectThenError). Neither can reproduce PostgreSQL's "a failed statement
// poisons the whole transaction" behavior.
//
//   - CreateUser's baseline role grant is non-fatal and runs in a SAVEPOINT (users.go): the
//     create succeeds, the failure is logged, and the user row commits without the grant.
//   - CreateProject's environment seeding is part of the create (catalog.go,
//     seedProjectEnvironment, FAULT-TRIAGE-1): the create fails and the project row rolls
//     back with the environment, so no project is left without the environments it was
//     created with.
package core

import (
	"bytes"
	"context"
	"log"
	"sync"
	"testing"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/stretchr/testify/require"
)

// capturedLogMu serializes withCapturedLog. The standard logger is global and
// the savepoint tests run in parallel: without it, a second capture that starts
// while the first is running takes over the output, and the first test's lines
// land in the second test's buffer (CI run 38935925421: the env-seed test's
// buffer held its later audit failures but none of its "Warning: project" lines).
var capturedLogMu sync.Mutex

// withCapturedLog redirects the standard logger to a buffer for the
// duration of fn, restoring it afterward.
func withCapturedLog(t *testing.T, fn func()) string {
	t.Helper()
	capturedLogMu.Lock()
	defer capturedLogMu.Unlock()
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(orig)
	fn()
	return buf.String()
}

// TestCreateProject_Postgres_EnvSeedFailureRollsBackTheProject: a real failing environment
// insert fails the whole create on PostgreSQL and leaves no project row behind.
func TestCreateProject_Postgres_EnvSeedFailureRollsBackTheProject(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	base := pgTestDSN(t)
	dsn := pgIsolatedSchemaDSN(t, base)

	db := pgOpen(t, dsn)
	require.NoError(t, db.AutoMigrate(&models.Project{}, &models.Environment{}))
	// Force EVERY insert into environments to fail for real — a genuine
	// PostgreSQL statement failure (SQLSTATE 23514, check_violation).
	require.NoError(t, db.Exec("ALTER TABLE environments ADD CONSTRAINT force_env_fail CHECK (1=0)").Error)

	c := NewKeyorixCore(localstore.NewLocalStorage(db))

	project, err := c.CreateProject(context.Background(), "pg-env-seed-rollback", "")
	require.Error(t, err, "CreateProject must fail when a default environment cannot be created")
	require.Nil(t, project)

	// Re-read via a fresh query, not the rolled-back transaction.
	var projectCount int64
	require.NoError(t, db.Model(&models.Project{}).Where("name = ?", "pg-env-seed-rollback").Count(&projectCount).Error)
	require.Zero(t, projectCount, "the project row must have rolled back with the failed environment insert")
	var envCount int64
	require.NoError(t, db.Model(&models.Environment{}).Count(&envCount).Error)
	require.Zero(t, envCount)
}

// TestCreateUser_PostgresSavepoint_RoleAssignFailureIsNonFatal is the GREEN
// case for CreateUser's baseline system_viewer role grant (users.go).
func TestCreateUser_PostgresSavepoint_RoleAssignFailureIsNonFatal(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	base := pgTestDSN(t)
	dsn := pgIsolatedSchemaDSN(t, base)

	db := pgOpen(t, dsn)
	require.NoError(t, db.AutoMigrate(dualControlModels...))

	c := NewKeyorixCore(localstore.NewLocalStorage(db))
	c.SetBootstrapToken("pg-savepoint-role-token")
	_, err := c.BootstrapSystem(context.Background(), &BootstrapRequest{
		Username: "admin", Email: "admin@example.com", Password: "BootstrapPass123!",
		DisplayName: "Admin", Token: "pg-savepoint-role-token",
	})
	require.NoError(t, err, "bootstrap seeds the system_viewer role CreateUser looks up")

	// Force EVERY new insert into user_roles to fail for real, AFTER
	// bootstrap's own admin role grant already landed — NOT VALID skips
	// validating that pre-existing row (which would otherwise itself violate
	// CHECK (1=0) and make this ALTER TABLE fail outright) while still
	// enforcing the check on every subsequent insert, which is all this test
	// needs: the sabotage must only affect the CreateUser call under test,
	// not bootstrap itself.
	require.NoError(t, db.Exec("ALTER TABLE user_roles ADD CONSTRAINT force_role_fail CHECK (1=0) NOT VALID").Error)

	var user *models.User
	logOutput := withCapturedLog(t, func() {
		var err error
		user, err = c.CreateUser(context.Background(), &CreateUserRequest{
			Username: "pg-savepoint-user", Email: "pg-savepoint-user@example.com", Password: "Qr7#Kp2$Lm5@Vn9!",
		})
		require.NoError(t, err, "CreateUser must succeed even though the system_viewer AssignRole insert fails")
	})
	require.NotZero(t, user.ID)
	require.Contains(t, logOutput, "users.CreateUser.AssignBaselineRole", "the swallowed AssignRole failure must be logged (via besteffort.Run), not silent")

	var userCount int64
	require.NoError(t, db.Model(&models.User{}).Where("id = ?", user.ID).Count(&userCount).Error)
	require.Equal(t, int64(1), userCount, "the user row must have survived — the savepoint must have contained the failure, not the whole transaction")

	var roleCount int64
	require.NoError(t, db.Model(&models.UserRole{}).Where("user_id = ?", user.ID).Count(&roleCount).Error)
	require.Zero(t, roleCount, "the sabotaged AssignRole insert must not have landed")
}
