// share_acl_oracle_test.go — OWNERSHIP-ORACLE-SHARE-1: the ownership oracle of
// transferOwnership (OWNERSHIP-ORACLE-1, #3977) checked on the other two routes that
// take a secret ID and a target user: POST /api/v1/secrets/{id}/share
// (core.ShareSecret, target RecipientID) and POST /api/v1/secrets/{id}/acl
// (core.GrantSecretACL, target userID).
//
// A caller who may not share / grant on a secret must get the same status, the same
// body and the same audit outcome whether
//
//	(a) the secret does not exist, or it exists and belongs to someone else, and
//	(b) the target user exists or not.
//
// Driven over the real router with real session tokens, on SQLite and (with
// KEYORIX_TEST_PG_DSN) on Postgres.
package http

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	appstorage "github.com/keyorixhq/keyorix/internal/storage"
)

const oracleMissingID = 999999

type oracleFixture struct {
	*recipientFixture
	olgaP    uint // secret in P owned by olga (project_admin of P)
	pavelPay uint // secret in payments owned by pavel (project_admin of payments)
	// blindTok is a member of P with secrets.write and NO secrets.read: a caller who
	// may not even see the secrets of P.
	blindTok string
}

func newOracleFixture(t *testing.T, backend string) *oracleFixture {
	t.Helper()
	cfg, _ := rrStorageConfig(t, backend)
	st, err := appstorage.NewStorageFactory().CreateStorage(cfg)
	require.NoError(t, err)
	f := &oracleFixture{recipientFixture: newRecipientFixtureOn(t, newShareDemoOn(t, core.NewKeyorixCore(st)))}
	ctx := context.Background()
	c := f.d.c
	envOf := func(projectID uint) uint {
		envs, err := c.ListEnvironments(ctx)
		require.NoError(t, err)
		for _, e := range envs {
			if e.ProjectID == projectID {
				return e.ID
			}
		}
		t.Fatalf("project %d has no environment", projectID)
		return 0
	}
	mk := func(name string, projectID, ownerID uint, owner string) uint {
		s, err := c.CreateSecret(ctx, &core.CreateSecretRequest{
			Name: name, Value: []byte("v1"), ProjectID: projectID, EnvironmentID: envOf(projectID),
			Type: "generic", CreatedBy: owner, OwnerID: ownerID,
		})
		require.NoError(t, err)
		return s.ID
	}
	perms, err := c.Storage().ListPermissions(ctx)
	require.NoError(t, err)
	var writeOnly []uint
	for _, p := range perms {
		if p.Name == "secrets.write" {
			writeOnly = append(writeOnly, p.ID)
		}
	}
	require.Len(t, writeOnly, 1)
	blindRole, _, err := c.CreateRole(ctx, f.d.adminID, "secret_write_only", "write secrets, not read them", writeOnly)
	require.NoError(t, err)
	blind, err := c.CreateUser(ctx, &core.CreateUserRequest{
		Username: "wanda", Email: "wanda@keyorix.demo", DisplayName: "Wanda Writeonly", Password: shareDemoPassword,
	})
	require.NoError(t, err)
	require.NoError(t, c.Storage().AssignRole(ctx, blind.ID, blindRole.ID, storage.Scope{ProjectID: f.d.projectID}))
	sess, _, err := c.Login(ctx, &core.LoginRequest{Username: "wanda", Password: shareDemoPassword})
	require.NoError(t, err)
	f.blindTok = sess.SessionToken

	f.olgaP = mk("oracle-olga-p", f.d.projectID, f.ownerID, "olga")
	f.pavelPay = mk("oracle-pavel-pay", f.otherProjectID, f.ids["pavel"], "pavel")
	return f
}

// oracleAnswer is everything a refused caller can observe, plus the audit outcome.
type oracleAnswer struct {
	code  int
	body  string
	audit string // sorted "event_type/success" of the rows the request added
}

// probe sends one request and returns its answer. The audit rows are those with an
// ID above the highest one before the request.
func (f *oracleFixture) probe(t *testing.T, tok, path string, body string, echo uint) oracleAnswer {
	t.Helper()
	ctx := context.Background()
	st := f.d.c.Storage()
	last := func() uint {
		zero := uint(0)
		evs, _, err := st.GetAuditLogs(ctx, &storage.AuditFilter{AfterID: &zero, PageSize: 100000})
		require.NoError(t, err)
		if len(evs) == 0 {
			return 0
		}
		return evs[len(evs)-1].ID
	}
	before := last()
	code, raw := doMachineRequest(t, f.d.srv, tok, http.MethodPost, path, []byte(body))
	evs, _, err := st.GetAuditLogs(ctx, &storage.AuditFilter{AfterID: &before, PageSize: 100000})
	require.NoError(t, err)
	var rows []string
	for _, e := range evs {
		ok := true
		if e.Success != nil {
			ok = *e.Success
		}
		rows = append(rows, fmt.Sprintf("%s/%v", e.EventType, ok))
	}
	slices.Sort(rows)
	// The refusal may quote the caller's OWN target id back ("user 7 is not a member");
	// that is an echo of the request, not a fact about the user.
	raw = strings.ReplaceAll(raw, fmt.Sprintf("user %d ", echo), "user <target> ")
	return oracleAnswer{code: code, body: raw, audit: strings.Join(rows, ",")}
}

func (f *oracleFixture) shareProbe(t *testing.T, tok string, secretID, recipient uint) oracleAnswer {
	t.Helper()
	return f.probe(t, tok, fmt.Sprintf("/api/v1/secrets/%d/share", secretID),
		fmt.Sprintf(`{"recipient_id":%d,"is_group":false,"permission":"read"}`, recipient), recipient)
}

func (f *oracleFixture) aclProbe(t *testing.T, tok string, secretID, userID uint) oracleAnswer {
	t.Helper()
	return f.probe(t, tok, fmt.Sprintf("/api/v1/secrets/%d/acl", secretID),
		fmt.Sprintf(`{"user_id":%d,"permissions":["secrets.read"]}`, userID), userID)
}

// requireSameAnswer fails when any probe answers differently from the first, and when
// the common answer is a success (the caller must have been refused) or wrote an
// audit row of the operation.
func requireSameAnswer(t *testing.T, answers map[string]oracleAnswer) {
	t.Helper()
	labels := make([]string, 0, len(answers))
	for l := range answers {
		labels = append(labels, l)
	}
	slices.Sort(labels)
	want := answers[labels[0]]
	assert.GreaterOrEqual(t, want.code, 400, "%s: the caller must be refused: %s", labels[0], want.body)
	assert.NotContains(t, want.audit, "share_created", labels[0])
	assert.NotContains(t, want.audit, "acl_granted", labels[0])
	for _, l := range labels[1:] {
		assert.Equal(t, want, answers[l], "%q answers differently from %q", l, labels[0])
	}
}

func forEachOracleBackend(t *testing.T, fn func(t *testing.T, f *oracleFixture)) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			fn(t, newOracleFixture(t, backend))
		})
	}
}

// (a) A caller who cannot see the secret: a missing ID and an existing one (in the
// caller's own project, in another project) answer alike.
func TestShareSecret_SecretExistenceOracle(t *testing.T) {
	forEachOracleBackend(t, func(t *testing.T, f *oracleFixture) {
		alice := f.d.aliceID
		// Each caller is compared over the secrets it may NOT share: oscar holds no role
		// anywhere; wendy writes in P but owns nothing; pavel administers payments only
		// (so pavelPay is his own), olga administers P only (olgaP is her own).
		for _, c := range f.refusedSecrets() {
			t.Run(c.name, func(t *testing.T) {
				answers := map[string]oracleAnswer{"missing": f.shareProbe(t, c.tok, oracleMissingID, alice)}
				for label, id := range c.secrets {
					answers[label] = f.shareProbe(t, c.tok, id, alice)
				}
				requireSameAnswer(t, answers)
				for label, id := range c.readable {
					got := f.shareProbe(t, c.tok, id, alice)
					assert.Equal(t, http.StatusForbidden, got.code, label)
					assert.Contains(t, got.body, "Only the secret's owner can share it", label)
				}
			})
		}
	})
}

type refusedCaller struct {
	name    string
	tok     string
	secrets map[string]uint // existing secrets the caller may not share / manage and may not read
	// readable are existing secrets the caller may read but does not own. Sharing them
	// is refused with the documented owner refusal (#2976): the caller can list the
	// secret, so the text tells it nothing it cannot see. ACL grants have no such text.
	readable map[string]uint
}

func (f *oracleFixture) refusedSecrets() []refusedCaller {
	return []refusedCaller{
		{name: "outsider", tok: f.outsiderTok, secrets: map[string]uint{"exists, in P": f.olgaP, "exists, in payments": f.pavelPay}},
		{name: "writer in P, not owner", tok: f.writerTok, secrets: map[string]uint{"exists, in payments": f.pavelPay}, readable: map[string]uint{"exists, in P": f.olgaP}},
		{name: "admin of payments", tok: f.otherAdminTok, secrets: map[string]uint{"exists, in P": f.olgaP}},
		{name: "admin of P", tok: f.ownerTok, secrets: map[string]uint{"exists, in payments": f.pavelPay}},
	}
}

// (b) The target user: a caller who may not share gets one answer for an existing
// user, a missing one and a non-member, whatever the secret.
func TestShareSecret_RecipientExistenceOracle(t *testing.T) {
	forEachOracleBackend(t, func(t *testing.T, f *oracleFixture) {
		targets := func(secretID uint, tok string) map[string]oracleAnswer {
			return map[string]oracleAnswer{
				"member":     f.shareProbe(t, tok, secretID, f.d.aliceID),
				"non-member": f.shareProbe(t, tok, secretID, f.ids["oscar"]),
				"missing":    f.shareProbe(t, tok, secretID, oracleMissingID),
				"deleted":    f.shareProbe(t, tok, secretID, f.ids["erin"]),
				"owner":      f.shareProbe(t, tok, secretID, f.ownerID),
			}
		}
		t.Run("non-owner with write on the secret", func(t *testing.T) {
			requireSameAnswer(t, targets(f.olgaP, f.writerTok))
		})
		t.Run("outsider", func(t *testing.T) {
			requireSameAnswer(t, targets(f.olgaP, f.outsiderTok))
		})
		t.Run("outsider, missing secret", func(t *testing.T) {
			requireSameAnswer(t, targets(oracleMissingID, f.outsiderTok))
		})
		// The owner is authorized, so a non-member, a missing and a deleted recipient
		// get the one refusal the service gives an unknown recipient (#4641).
		t.Run("owner: unknown recipients alike", func(t *testing.T) {
			requireSameAnswer(t, map[string]oracleAnswer{
				"non-member": f.shareProbe(t, f.ownerTok, f.olgaP, f.ids["oscar"]),
				"missing":    f.shareProbe(t, f.ownerTok, f.olgaP, oracleMissingID),
				"deleted":    f.shareProbe(t, f.ownerTok, f.olgaP, f.ids["erin"]),
			})
		})
	})
}

// (a) for ACL grants.
func TestGrantSecretACL_SecretExistenceOracle(t *testing.T) {
	forEachOracleBackend(t, func(t *testing.T, f *oracleFixture) {
		alice := f.d.aliceID
		// wendy holds secrets.read/write at P but not secrets.manage; oscar nothing.
		for _, c := range f.refusedSecrets() {
			t.Run(c.name, func(t *testing.T) {
				answers := map[string]oracleAnswer{"missing": f.aclProbe(t, c.tok, oracleMissingID, alice)}
				for label, id := range c.secrets {
					answers[label] = f.aclProbe(t, c.tok, id, alice)
				}
				for label, id := range c.readable {
					answers[label] = f.aclProbe(t, c.tok, id, alice)
				}
				requireSameAnswer(t, answers)
			})
		}
	})
}

// (b) for ACL grants.
func TestGrantSecretACL_GranteeExistenceOracle(t *testing.T) {
	forEachOracleBackend(t, func(t *testing.T, f *oracleFixture) {
		targets := func(secretID uint, tok string) map[string]oracleAnswer {
			return map[string]oracleAnswer{
				"member":     f.aclProbe(t, tok, secretID, f.d.aliceID),
				"non-member": f.aclProbe(t, tok, secretID, f.ids["oscar"]),
				"missing":    f.aclProbe(t, tok, secretID, oracleMissingID),
				"deleted":    f.aclProbe(t, tok, secretID, f.ids["erin"]),
			}
		}
		t.Run("writer without manage", func(t *testing.T) {
			requireSameAnswer(t, targets(f.olgaP, f.writerTok))
		})
		t.Run("outsider", func(t *testing.T) {
			requireSameAnswer(t, targets(f.olgaP, f.outsiderTok))
		})
		// A project admin is authorized: a non-member and a missing grantee get the one
		// "not a member" refusal (a deleted grantee: TestGrantSecretACL_DeletedGrantee).
		t.Run("admin: unknown grantees alike", func(t *testing.T) {
			requireSameAnswer(t, map[string]oracleAnswer{
				"non-member": f.aclProbe(t, f.ownerTok, f.olgaP, f.ids["oscar"]),
				"missing":    f.aclProbe(t, f.ownerTok, f.olgaP, oracleMissingID),
			})
		})
	})
}
