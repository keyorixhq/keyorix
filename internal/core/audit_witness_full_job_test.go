package core

// A witness failure (the host's witness file certifies more than the database)
// is not about the rows, so a passing full verification job must not clear it:
// it used to, and the next checkpoint recorded it again, the status flapping
// between broken and valid. It clears only once the witness agrees with the
// database again. Run on SQLite and PostgreSQL (fcRun): the witness file is
// wired on SQLite installs only, but the clearing rule is the same code.

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fcFullJob runs one full verification job to completion and requires it to
// pass: the rows themselves are intact.
func fcFullJob(t *testing.T, c *KeyorixCore) {
	t.Helper()
	job := waitAuditJob(t, c, startFullJobWhenFree(t, c))
	require.Equal(t, AuditVerifyJobSucceeded, job.State, "job error: %s", job.Error)
	require.NotNil(t, job.Result)
	require.True(t, job.Result.Valid, "the walk itself is clean: %s", job.Result.Reason)
}

func fcFailure(t *testing.T, c *KeyorixCore) *auditVerifyFailure {
	t.Helper()
	st, reason, err := c.loadAuditVerifyStateUnobserved(context.Background())
	require.NoError(t, err)
	require.Empty(t, reason)
	return st.Failure
}

func TestAuditWitness_FailureSurvivesCleanFullJobUntilWitnessAgrees(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		w := filepath.Join(t.TempDir(), ".audit-highwater-witness")
		withWitness(e.c, w)
		fcCertify(t, e)

		// The witness certifies more than the database holds: five events past
		// the database's own mark, as an older database copy put back leaves it.
		cp, b, sig, ok := parseAuditHighWaterSealed(readWitnessFile(t, w))
		require.True(t, ok)
		above := *cp
		above.ChainedEvents += 5
		planted := auditHighWaterValueSealed(&above, b, sig)
		require.NoError(t, os.WriteFile(w, []byte(planted), 0o600))

		e.clk.advance()
		logIncrEvents(t, e.c, e.clk, 1)
		if _, err := e.c.RunAuditVerificationTick(ctx); err != nil {
			require.ErrorIs(t, err, ErrAuditCheckpointRefused)
		}
		f := fcFailure(t, e.c)
		require.NotNil(t, f, "the checkpoint write records the witness refusal")
		require.Equal(t, auditWitnessSource, f.Source)
		assert.Equal(t, planted, readWitnessFile(t, w), "the witness is left in place")

		// A clean full walk proves the rows, not that this is the newest
		// database: the witness failure stands and the status stays broken.
		fcFullJob(t, e.c)
		f = fcFailure(t, e.c)
		require.NotNil(t, f, "a passing full job does not clear a witness failure while the witness still certifies more")
		assert.Equal(t, auditWitnessSource, f.Source)
		assert.Equal(t, AuditVerifyStatusBroken, incrVerify(t, e.c).Status)

		// The witness agrees again (here: the altered file is put back to the
		// database's own mark): the next passing full job clears the failure.
		mark, ok, err := e.c.storage.GetSystemMetadata(ctx, auditHighWaterKey)
		require.NoError(t, err)
		require.True(t, ok)
		require.NoError(t, os.WriteFile(w, []byte(mark), 0o600))
		fcFullJob(t, e.c)
		assert.Nil(t, fcFailure(t, e.c), "the witness agrees: the passing full job clears the failure")
	})
}
