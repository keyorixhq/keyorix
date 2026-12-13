package encryption

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/require"
)

// aadUpgradeExemptions are the SweepAllTables sweeps that upgrade legacy rows
// but are not in authAADUpgradeSweeps, each with the reason.
var aadUpgradeExemptions = map[string]string{
	"sweepSecretVersions":       "AAD-bound since the M2 migration; a legacy row is upgraded by a DEK rotation's sweep (UpgradeAuthAAD's doc comment)",
	"sweepNotificationChannels": "no ciphertext without AAD can exist (the sweep refuses one); its legacy count is plaintext URLs from an install that ran with encryption off, and upgrade-aad binds ciphertext, it does not encrypt a plaintext column",
}

// legacyUpgradingSweeps returns the sweeps SweepAllTables (sweep.go) calls
// with three results: (rows, legacy rows upgraded, error). A sweep with two
// results (sweepTLSCA, sweepACMECache) has no legacy no-AAD form.
func legacyUpgradingSweeps(t *testing.T) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "sweep.go", nil, 0)
	require.NoError(t, err)
	var out []string
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Name.Name != "SweepAllTables" {
			continue
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			as, ok := n.(*ast.AssignStmt)
			if !ok || len(as.Lhs) != 3 || len(as.Rhs) != 1 {
				return true
			}
			if call, ok := as.Rhs[0].(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok && strings.HasPrefix(id.Name, "sweep") {
					out = append(out, id.Name)
				}
			}
			return true
		})
	}
	return out
}

// upgradeAADSweepNames is authAADUpgradeSweeps' functions by name.
func upgradeAADSweepNames() []string {
	var out []string
	for _, s := range authAADUpgradeSweeps {
		full := runtime.FuncForPC(reflect.ValueOf(s.sweep).Pointer()).Name()
		out = append(out, full[strings.LastIndex(full, ".")+1:])
	}
	return out
}

// aadUpgradeCoverageProblems is the guard's check, separate so its red case
// can be watched (TestUpgradeAuthAAD_CoverageGuardReportsAMissingSweep).
func aadUpgradeCoverageProblems(rotationSweeps, upgradeSweeps []string, exempt map[string]string) []string {
	var problems []string
	for _, s := range rotationSweeps {
		_, ex := exempt[s]
		if !slices.Contains(upgradeSweeps, s) && !ex {
			problems = append(problems, s+" upgrades legacy no-AAD rows in a DEK rotation but not in upgrade-aad: add it to authAADUpgradeSweeps (service_rotation.go), or to aadUpgradeExemptions with the reason no such row can exist")
		}
	}
	for _, s := range upgradeSweeps {
		if !slices.Contains(rotationSweeps, s) {
			problems = append(problems, s+" is in authAADUpgradeSweeps but SweepAllTables does not call it: a DEK rotation would not re-encrypt that table")
		}
	}
	for s := range exempt {
		if !slices.Contains(rotationSweeps, s) {
			problems = append(problems, "aadUpgradeExemptions has "+s+", which SweepAllTables no longer calls: remove the entry")
		}
		if slices.Contains(upgradeSweeps, s) {
			problems = append(problems, "aadUpgradeExemptions has "+s+", which upgrade-aad now covers: remove the entry")
		}
	}
	return problems
}

// TestUpgradeAuthAAD_CoversEverySweepThatUpgradesLegacyRows (KEY-HYGIENE-TAILS-1
// item 3): every sweep of a DEK rotation that upgrades legacy no-AAD rows is
// also one of upgrade-aad's, or exempted with the reason. upgrade-aad covered
// three of the six such sweeps, so api_tokens, api_clients and password_resets
// rows from v0.1.0-v0.91.0 stayed unbound until a full DEK rotation.
//
// What it does not see: an encrypted column written outside SweepAllTables'
// sweeps (TestSweptModels_MatchSweptFields and TestSweptTableReaders_CoverEverySweptModel own
// that), and whether an exemption's reason is true.
func TestUpgradeAuthAAD_CoversEverySweepThatUpgradesLegacyRows(t *testing.T) {
	rotation := legacyUpgradingSweeps(t)
	if len(rotation) < 6 {
		t.Fatalf("found %d legacy-upgrading sweeps in SweepAllTables (%v), want at least 6: the parser no longer recognises the call shape", len(rotation), rotation)
	}
	for _, p := range aadUpgradeCoverageProblems(rotation, upgradeAADSweepNames(), aadUpgradeExemptions) {
		t.Error(p)
	}
}

// TestUpgradeAuthAAD_CoverageGuardReportsAMissingSweep watches the guard go
// red: upgrade-aad's list without api_clients (one of the three sweeps it
// lacked before this change) is reported, and nothing else is.
func TestUpgradeAuthAAD_CoverageGuardReportsAMissingSweep(t *testing.T) {
	upgrade := slices.DeleteFunc(upgradeAADSweepNames(), func(s string) bool { return s == "sweepAPIClients" })
	problems := aadUpgradeCoverageProblems(legacyUpgradingSweeps(t), upgrade, aadUpgradeExemptions)
	require.Len(t, problems, 1)
	require.Contains(t, problems[0], "sweepAPIClients upgrades legacy no-AAD rows")
}

// TestPreviewAuthAADUpgrade_CountsPerTableAndWritesNothing: upgrade-aad's dry
// run reports every covered table with its row and legacy-row count, and the
// rows are byte for byte what they were.
func TestPreviewAuthAADUpgrade_CountsPerTableAndWritesNothing(t *testing.T) {
	db := newTestDB(t)
	svc, _ := newTestService(t, "test-passphrase")
	legacyEnc, legacyMeta, err := svc.EncryptSecret([]byte("legacy-client-secret"))
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.APIClient{Name: "legacy", ClientID: "c-legacy", ClientSecret: "h1", EncryptedClientSecret: legacyEnc, ClientSecretMetadata: legacyMeta}).Error)
	boundEnc, boundMeta, err := svc.EncryptSecretWithAAD([]byte("bound-client-secret"), APIClientSecretAAD("c-bound"))
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.APIClient{Name: "bound", ClientID: "c-bound", ClientSecret: "h2", EncryptedClientSecret: boundEnc, ClientSecretMetadata: boundMeta}).Error)
	owner := uint(3)
	tokEnc, tokMeta, err := svc.EncryptSecret([]byte("legacy-token"))
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.APIToken{ClientID: 1, UserID: &owner, Token: "h3", EncryptedToken: tokEnc, TokenMetadata: tokMeta}).Error)

	counts, err := svc.PreviewAuthAADUpgrade(db)
	require.NoError(t, err)
	got := map[string]AADUpgradeCount{}
	for _, c := range counts {
		got[c.Table] = c
	}
	require.Len(t, counts, len(authAADUpgradeSweeps), "one line per covered table, empty ones included")
	require.Equal(t, AADUpgradeCount{Table: "api_clients", Rows: 2, Legacy: 1}, got["api_clients"])
	require.Equal(t, AADUpgradeCount{Table: "api_tokens", Rows: 1, Legacy: 1}, got["api_tokens"])
	require.Equal(t, AADUpgradeCount{Table: "mfa_secrets"}, got["mfa_secrets"])

	var c models.APIClient
	require.NoError(t, db.First(&c, "client_id = ?", "c-legacy").Error)
	require.True(t, bytes.Equal(c.EncryptedClientSecret, legacyEnc), "the dry run rewrote api_clients")
	var tk models.APIToken
	require.NoError(t, db.First(&tk, "token = ?", "h3").Error)
	require.True(t, bytes.Equal(tk.EncryptedToken, tokEnc), "the dry run rewrote api_tokens")
}
