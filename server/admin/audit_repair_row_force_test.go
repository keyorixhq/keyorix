// audit_repair_row_force_test.go — the #5203 review's non-blocking items on
// the command: --force is refused through the real entry point, and a SQLite
// copy's recorded digest covers the -wal its rows are read with.
package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestRepairRow_Command_ForceRefused: with the exclusive lock not taken and
// --force given, runRepairRow refuses after the lock attempt and writes
// nothing.
func TestRepairRow_Command_ForceRefused(t *testing.T) {
	e := repairRowSQLite(t)
	orig := e.modify(t, 5)
	repairRowSetFlags(e.writeJSON(t, orig), 5)
	repairRowConfirm = true
	cfgPath := filepath.Join(e.dir, "keyorix.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte("storage:\n  type: local\n  database:\n    path: "+e.dbPath+"\n  encryption:\n    enabled: true\n"), 0o600))
	oldCfg := configPathFlag
	t.Cleanup(func() { configPathFlag = oldCfg })
	configPathFlag = cfgPath
	calls := stubLockSeams(t, func(*config.Config) error { return nil })
	forceFlag = true

	r, w, err := os.Pipe()
	require.NoError(t, err)
	oldStdin := os.Stdin
	t.Cleanup(func() { os.Stdin = oldStdin; _ = r.Close() })
	os.Stdin = r
	_, err = w.WriteString(repairRowTestRecoveryKey + "\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	before := acceptLossWrites(t, e.db, e.dbPath)
	err = runRepairRow(repairRowCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--force is refused")
	assert.Contains(t, *calls, "acquire", "the refusal comes after the lock attempt --force bypassed")
	assert.Equal(t, before, acceptLossWrites(t, e.db, e.dbPath))
	assert.Equal(t, "forged by a database writer", e.row(t, 5).Description)
}

// TestRepairRow_SQLiteCopy_DigestCoversWAL: the rows are read with the copy's
// -wal applied, so the recorded SHA-256 covers the file, then the -wal; with
// no -wal it is the file's own SHA-256.
func TestRepairRow_SQLiteCopy_DigestCoversWAL(t *testing.T) {
	e := repairRowSQLite(t)
	p := filepath.Join(e.dir, "copy.db")
	require.NoError(t, e.db.Exec("VACUUM INTO ?", p).Error)
	file, err := os.ReadFile(p)
	require.NoError(t, err)

	o, err := readRepairOriginal(p, []uint{2})
	require.NoError(t, err)
	sum := sha256.Sum256(file)
	assert.Equal(t, hex.EncodeToString(sum[:]), o.Digest)
	assert.Equal(t, "SQLite database copy", o.Kind)

	wal := []byte("not a real wal: it changes the digest all the same")
	require.NoError(t, os.WriteFile(p+"-wal", wal, 0o600))
	o, err = readRepairOriginal(p, []uint{2})
	require.NoError(t, err)
	sum = sha256.Sum256(append(append([]byte{}, file...), wal...))
	assert.Equal(t, hex.EncodeToString(sum[:]), o.Digest)
	assert.Contains(t, o.Kind, "with its -wal")
	assert.Equal(t, e.row(t, 2).EntryHash, o.Rows[2].EntryHash)
}
