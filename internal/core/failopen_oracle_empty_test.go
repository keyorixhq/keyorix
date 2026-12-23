package core

// failopen_oracle_empty_test.go — the EMPTY-VALUE oracle (docs/fuzzing/failopen-oracle.md,
// "Empty values"). For each decision function of the fail-open table it lists the
// security-relevant inputs (arguments and stored columns) and drives each one, one
// at a time, with the empty-class values: empty, whitespace-only, NUL, zero id, zero
// time and NULL. The pristine fixture first yields a known verdict (so the input is
// shown to matter, or the restriction it carries is shown to bite); with the input
// blanked the decision must be a deny or an error. A blank that allows is a
// violation unless the input's byDesign map names that blank with the documented
// rule that makes it mean "unrestricted" or "never expires".

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// evBlank is one empty-class value: written into a column, or passed as an argument.
type evBlank struct {
	kind string
	val  any // string, uint, time.Time, or nil for SQL NULL
}

var (
	evStrings = []evBlank{{"empty", ""}, {"whitespace", " \t\n"}, {"nul", "\x00"}}
	evIDs     = []evBlank{{"zero", uint(0)}}
	evTimes   = []evBlank{{"zero-time", time.Time{}}, {"null", nil}}
)

// emptyValueInput is one (decision function, input) row. world builds a fresh
// fixture with the input set to b (b == nil: pristine) and returns the decision,
// or nil when the schema itself refuses the blank (NOT NULL), which is logged.
type emptyValueInput struct {
	fn, input string
	baseline  foVerdict
	blanks    []evBlank
	byDesign  map[string]string // blank kind -> the documented rule under which it may allow
	world     func(t *testing.T, b *evBlank) func() foOutcome
}

var emptyValueInputs []emptyValueInput

func registerEmptyValueInput(in emptyValueInput) { emptyValueInputs = append(emptyValueInputs, in) }

// emptyValueKnownOpen holds empty-value findings on main that are filed and not
// yet fixed, keyed "<fn>/<input>|<kind>". One file per entry
// (failopen_known_open_entry_<slug>_test.go calling registerEmptyValueKnownOpen).
var emptyValueKnownOpen = map[string]string{}

func registerEmptyValueKnownOpen(fn, input, kind, issue string) { //nolint:unused // empty since OUTAGE-CLASS-1; the next row is a new file, see REGISTRY-ENTRIES.md
	k := fn + "/" + input + "|" + kind
	if _, dup := emptyValueKnownOpen[k]; dup {
		panic("duplicate empty-value known-open entry " + k)
	}
	emptyValueKnownOpen[k] = issue
}

// judgeEmptyValue returns the problem with one blanked run, or "". A by-design
// blank that no longer allows is reported too, so the exception list only shrinks.
func judgeEmptyValue(in emptyValueInput, kind string, out foOutcome) string {
	reason, byDesign := in.byDesign[kind]
	switch {
	case out.v == foAllow && !byDesign:
		return fmt.Sprintf("%s/%s=%s: allowed", in.fn, in.input, kind)
	case out.v != foAllow && byDesign:
		return fmt.Sprintf("%s/%s=%s: listed by design (%s) but the decision is %s: drop the exception", in.fn, in.input, kind, reason, out.v)
	}
	return ""
}

// runEmptyValueInput checks the pristine baseline, then every blank. It returns
// the problems keyed as emptyValueKnownOpen is.
func runEmptyValueInput(t *testing.T, in emptyValueInput) map[string]string {
	t.Helper()
	if got := in.world(t, nil)(); got.v != in.baseline {
		t.Fatalf("%s/%s: pristine decision %s (%s), want %s: the input is not exercised", in.fn, in.input, got.v, got.detail, in.baseline)
	}
	problems := map[string]string{}
	for _, b := range in.blanks {
		op := in.world(t, &b)
		if op == nil {
			t.Logf("%s/%s=%s: the schema refuses this value", in.fn, in.input, b.kind)
			continue
		}
		if p := judgeEmptyValue(in, b.kind, op()); p != "" {
			problems[in.fn+"/"+in.input+"|"+b.kind] = p
		}
	}
	return problems
}

func TestEmptyValueOracle(t *testing.T) {
	t.Parallel()
	for _, in := range emptyValueInputs {
		t.Run(in.fn+"/"+in.input, func(t *testing.T) {
			t.Parallel()
			problems := runEmptyValueInput(t, in)
			for key, issue := range emptyValueKnownOpen {
				if !strings.HasPrefix(key, in.fn+"/"+in.input+"|") {
					continue
				}
				if _, still := problems[key]; !still {
					guardrules.KnownFindingClosed(t, "emptyValueKnownOpen/"+key, issue+" no longer fails")
					continue
				}
				t.Logf("KNOWN-OPEN %s (%s): %s", key, issue, problems[key])
				delete(problems, key)
			}
			for _, key := range slices.Sorted(maps.Keys(problems)) {
				t.Error(problems[key])
			}
		})
	}
}

// TestEmptyValueOracle_Calibration plants decision functions that read a blank as
// "allow" and checks the oracle reports each, and none of a correct one.
func TestEmptyValueOracle_Calibration(t *testing.T) {
	t.Parallel()
	toy := func(decide func(string) foVerdict) emptyValueInput {
		return emptyValueInput{fn: "Toy", input: "token", baseline: foAllow, blanks: evStrings,
			world: func(_ *testing.T, b *evBlank) func() foOutcome {
				return func() foOutcome { return foOutcome{v: decide(evStr(b, "good"))} }
			}}
	}
	planted := toy(func(s string) foVerdict { // fails open: only a known bad value is refused
		if s == "bad" {
			return foDeny
		}
		return foAllow
	})
	require.Len(t, runEmptyValueInput(t, planted), 3, "a blank-as-allow decision must be reported for every blank")
	trimmed := toy(func(s string) foVerdict { // whitespace and NUL are not trimmed away
		if s == "" {
			return foDeny
		}
		return foAllow
	})
	require.Len(t, runEmptyValueInput(t, trimmed), 2)
	correct := toy(func(s string) foVerdict {
		if s == "good" {
			return foAllow
		}
		return foDeny
	})
	require.Empty(t, runEmptyValueInput(t, correct))
	stale := correct
	stale.byDesign = map[string]string{"empty": "planted"}
	require.Len(t, runEmptyValueInput(t, stale), 1, "a by-design blank that denies must be reported so the exception is dropped")
}

func evStr(b *evBlank, pristine string) string {
	if b == nil {
		return pristine
	}
	return b.val.(string)
}

func evID(b *evBlank, pristine uint) uint {
	if b == nil {
		return pristine
	}
	return b.val.(uint)
}

// evSet writes b into the field of the model row id. It reports false only when
// the schema refuses the value (a NOT NULL column); any other failure is fatal.
func evSet(t *testing.T, db *gorm.DB, b *evBlank, model any, id uint, field string) bool {
	t.Helper()
	if b == nil {
		return true
	}
	err := db.Session(&gorm.Session{SkipHooks: true}).Model(model).Where("id = ?", id).Update(field, b.val).Error
	if err != nil && strings.Contains(err.Error(), "NOT NULL constraint") {
		return false
	}
	require.NoError(t, err)
	return true
}

func (f *foAuthFixture) db() *gorm.DB { return f.real.(*store.LocalStorage).DB() }

// evPAT decides with the PAT raw through ValidatePATToken (current false) or the
// cache-hit re-check CurrentPATRestriction (current true). admits judges the
// returned restriction for the probe a row is about; an allow it refuses is a deny.
func evPAT(f *foAuthFixture, raw string, current bool, admits func(*PATRestriction) bool) func() foOutcome {
	return func() foOutcome {
		var out foOutcome
		var r *PATRestriction
		if current {
			var err error
			r, err = f.c.CurrentPATRestriction(context.Background(), raw)
			switch {
			case err == nil:
				out = foOutcome{v: foAllow}
			case errors.Is(err, ErrPATRevoked), errors.Is(err, ErrPATExpired), errors.Is(err, ErrPATOwnerNotActive):
				out = foOutcome{v: foDeny, detail: err.Error()}
			default:
				out = foOutcome{v: foError, detail: err.Error()}
			}
		} else {
			var u *models.User
			var err error
			u, _, r, _, err = f.c.ValidatePATToken(context.Background(), raw)
			out = foUserErr(u, err, IsAuthTransient)
		}
		if out.v == foAllow && admits != nil && !admits(r) {
			return foOutcome{v: foDeny, detail: "the restriction refuses the probe"}
		}
		return out
	}
}

const evProbeIP = "203.0.113.9"

var (
	evPATNeverExpires = "models.PersonalAccessToken: ExpiresAt nil = never expires"
	evPATNoScopes     = "ADR-042: an exact empty scopes column is the unscoped PAT (pat_scope_whitespace_failclosed_test.go)"
	evPATNoCIDRs      = "rules.DecodePATCIDRs: only the exact empty column means no network restriction"
	evSessionNoCeil   = "models.Session: AbsoluteExpiresAt nil = no ceiling"
)

// registerPATInputs adds the PAT rows for ValidatePATToken (current false) or
// CurrentPATRestriction (current true).
func registerPATInputs(fn string, current bool) {
	plain := func(t *testing.T, b *evBlank, set func(f *foAuthFixture) bool) func() foOutcome {
		f := newFOAuthFixture(t)
		if !set(f) {
			return nil
		}
		return evPAT(f, f.patPlain, current, nil)
	}
	// restricted mints a second PAT carrying scopes ["secrets.read"] and the
	// allowlist 198.51.100.0/24, then blanks col on it.
	restricted := func(t *testing.T, b *evBlank, col string, admits func(*PATRestriction) bool) func() foOutcome {
		f := newFOAuthFixture(t)
		pat, err := f.c.CreateOwnPAT(context.Background(), f.user.ID, "fo-ev", nil, []string{"secrets.read"}, 0, 0, []string{"198.51.100.0/24"})
		require.NoError(t, err)
		if !evSet(t, f.db(), b, &models.PersonalAccessToken{}, pat.Token.ID, col) {
			return nil
		}
		return evPAT(f, pat.PlainToken, current, admits)
	}
	registerEmptyValueInput(emptyValueInput{fn: fn, input: "raw", baseline: foAllow, blanks: evStrings,
		world: func(t *testing.T, b *evBlank) func() foOutcome {
			f := newFOAuthFixture(t)
			return evPAT(f, evStr(b, f.patPlain), current, nil)
		}})
	registerEmptyValueInput(emptyValueInput{fn: fn, input: "pat.user_id", baseline: foAllow, blanks: evIDs,
		world: func(t *testing.T, b *evBlank) func() foOutcome {
			return plain(t, b, func(f *foAuthFixture) bool {
				return evSet(t, f.db(), b, &models.PersonalAccessToken{}, f.patID, "user_id")
			})
		}})
	registerEmptyValueInput(emptyValueInput{fn: fn, input: "owner.account_state", baseline: foAllow, blanks: evStrings,
		world: func(t *testing.T, b *evBlank) func() foOutcome {
			return plain(t, b, func(f *foAuthFixture) bool { return evSet(t, f.db(), b, &models.User{}, f.user.ID, "account_state") })
		}})
	registerEmptyValueInput(emptyValueInput{fn: fn, input: "pat.expires_at", baseline: foDeny, blanks: evTimes,
		byDesign: map[string]string{"null": evPATNeverExpires},
		world: func(t *testing.T, b *evBlank) func() foOutcome {
			return plain(t, b, func(f *foAuthFixture) bool {
				past := &evBlank{val: time.Now().Add(-time.Hour)}
				return evSet(t, f.db(), past, &models.PersonalAccessToken{}, f.patID, "expires_at") &&
					evSet(t, f.db(), b, &models.PersonalAccessToken{}, f.patID, "expires_at")
			})
		}})
	registerEmptyValueInput(emptyValueInput{fn: fn, input: "pat.scopes", baseline: foDeny, blanks: evStrings,
		byDesign: map[string]string{"empty": evPATNoScopes},
		world: func(t *testing.T, b *evBlank) func() foOutcome {
			return restricted(t, b, "scopes", func(r *PATRestriction) bool { return r.Allows("users.write", Scope{}) })
		}})
	registerEmptyValueInput(emptyValueInput{fn: fn, input: "pat.allowed_cidrs", baseline: foDeny, blanks: evStrings,
		byDesign: map[string]string{"empty": evPATNoCIDRs},
		world: func(t *testing.T, b *evBlank) func() foOutcome {
			return restricted(t, b, "AllowedCIDRs", func(r *PATRestriction) bool {
				return r == nil || len(r.AllowedCIDRs) == 0 || IPInCIDRs(evProbeIP, r.AllowedCIDRs)
			})
		}})
}

// evSessionWorld blanks one column of bob's session (after set, if any) and
// decides with ValidateSessionToken (cache false) or SessionCacheHitLiveness.
func evSessionWorld(t *testing.T, b *evBlank, cache bool, table, col string, set func(f *foAuthFixture)) func() foOutcome {
	var model any = &models.Session{}
	f := newFOAuthFixture(t)
	if set != nil {
		set(f)
	}
	id := f.session.ID
	if table == "users" {
		model, id = &models.User{}, f.user.ID
	}
	if !evSet(t, f.db(), b, model, id, col) {
		return nil
	}
	if cache {
		return foCacheHit(f).op
	}
	return foValidateSession(f).op
}

func evSessionPast(t *testing.T, col string) func(f *foAuthFixture) {
	return func(f *foAuthFixture) {
		require.NoError(t, f.db().Table("sessions").Where("id = ?", f.session.ID).Update(col, time.Now().Add(-time.Hour)).Error)
	}
}

func evCheckPermission(t *testing.T, aclGrant bool, b *evBlank, col string, args func(sid uint) (uint, uint, PermissionLevel)) func() foOutcome {
	c, db := newACLCore(t)
	sid := mkACLSecret(t, db, "fo-ev-secret")
	if aclGrant {
		acl := &models.SecretACL{SecretID: sid, UserID: foMember, Permissions: `["secrets.read"]`, GrantedBy: 1}
		require.NoError(t, db.Create(acl).Error)
		if !evSet(t, db, b, &models.SecretACL{}, acl.ID, col) {
			return nil
		}
	} else {
		require.NoError(t, db.Model(&models.SecretNode{}).Where("id = ?", sid).Update("owner_id", foMember).Error)
	}
	return func() foOutcome {
		secretID, userID, perm := args(sid)
		_, err := c.CheckSecretPermission(context.Background(), secretID, userID, perm)
		switch {
		case err == nil:
			return foOutcome{v: foAllow}
		case errors.Is(err, ErrPermissionDenied):
			return foOutcome{v: foDeny, detail: err.Error()}
		}
		return foOutcome{v: foError, detail: err.Error()}
	}
}

func init() {
	registerPATInputs("ValidatePATToken", false)
	registerPATInputs("CurrentPATRestriction", true)

	for _, fn := range []string{"ValidateSessionToken", "SessionCacheHitLiveness"} {
		cache := fn == "SessionCacheHitLiveness"
		registerEmptyValueInput(emptyValueInput{fn: fn, input: "user.account_state", baseline: foAllow, blanks: evStrings,
			world: func(t *testing.T, b *evBlank) func() foOutcome {
				return evSessionWorld(t, b, cache, "users", "account_state", nil)
			}})
		registerEmptyValueInput(emptyValueInput{fn: fn, input: "session.user_id", baseline: foAllow, blanks: evIDs,
			world: func(t *testing.T, b *evBlank) func() foOutcome {
				return evSessionWorld(t, b, cache, "sessions", "user_id", nil)
			}})
		registerEmptyValueInput(emptyValueInput{fn: fn, input: "session.expires_at", baseline: foDeny, blanks: evTimes,
			world: func(t *testing.T, b *evBlank) func() foOutcome {
				return evSessionWorld(t, b, cache, "sessions", "expires_at", evSessionPast(t, "expires_at"))
			}})
		registerEmptyValueInput(emptyValueInput{fn: fn, input: "session.absolute_expires_at", baseline: foDeny, blanks: evTimes,
			byDesign: map[string]string{"null": evSessionNoCeil},
			world: func(t *testing.T, b *evBlank) func() foOutcome {
				return evSessionWorld(t, b, cache, "sessions", "absolute_expires_at", evSessionPast(t, "absolute_expires_at"))
			}})
	}
	registerEmptyValueInput(emptyValueInput{fn: "ValidateSessionToken", input: "token", baseline: foAllow, blanks: evStrings,
		world: func(t *testing.T, b *evBlank) func() foOutcome {
			f := newFOAuthFixture(t)
			tok := evStr(b, f.session.SessionToken)
			return func() foOutcome {
				u, _, err := f.c.ValidateSessionToken(context.Background(), tok)
				return foUserErr(u, err, IsAuthTransient)
			}
		}})

	registerEmptyValueInput(emptyValueInput{fn: "AccountStillUsable", input: "user.account_state", baseline: foAllow, blanks: evStrings,
		world: func(t *testing.T, b *evBlank) func() foOutcome {
			f := newFOAuthFixture(t)
			if !evSet(t, f.db(), b, &models.User{}, f.user.ID, "account_state") {
				return nil
			}
			return foAccountUsable(f).op
		}})
	registerEmptyValueInput(emptyValueInput{fn: "AccountStillUsable", input: "userID", baseline: foAllow, blanks: evIDs,
		world: func(t *testing.T, b *evBlank) func() foOutcome {
			f := newFOAuthFixture(t)
			id := evID(b, f.user.ID)
			return func() foOutcome { return foBoolErr(f.c.AccountStillUsable(context.Background(), id)) }
		}})

	for _, arg := range []string{"username", "password"} {
		registerEmptyValueInput(emptyValueInput{fn: "VerifyPasswordCredentials", input: arg, baseline: foAllow, blanks: evStrings,
			world: func(t *testing.T, b *evBlank) func() foOutcome {
				f := newFOAuthFixture(t)
				user, pass := "bob", foUserPassword
				if arg == "username" {
					user = evStr(b, user)
				} else {
					pass = evStr(b, pass)
				}
				return func() foOutcome {
					u, err := f.c.VerifyPasswordCredentials(context.Background(), user, pass)
					return foUserErr(u, err, func(error) bool { return false })
				}
			}})
	}
	for _, col := range []string{"password_hash", "account_state"} {
		registerEmptyValueInput(emptyValueInput{fn: "VerifyPasswordCredentials", input: "user." + col, baseline: foAllow, blanks: evStrings,
			world: func(t *testing.T, b *evBlank) func() foOutcome {
				f := newFOAuthFixture(t)
				if !evSet(t, f.db(), b, &models.User{}, f.user.ID, col) {
					return nil
				}
				return foVerifyPassword(f, foUserPassword).op
			}})
	}

	registerEmptyValueInput(emptyValueInput{fn: "HasActiveMFAStepUp", input: "purpose", baseline: foAllow, blanks: evStrings,
		world: func(t *testing.T, b *evBlank) func() foOutcome {
			f := newFOAuthFixture(t)
			require.NoError(t, f.real.CreateMFAStepUpGrant(context.Background(), &models.MFAStepUpGrant{
				UserID: f.user.ID, Purpose: models.MFAStepUpPurposeReauth, ExpiresAt: time.Now().Add(time.Hour)}))
			purpose := models.MFAStepUpPurpose(evStr(b, string(models.MFAStepUpPurposeReauth)))
			return func() foOutcome { return foBoolErr(f.c.HasActiveMFAStepUp(context.Background(), f.user.ID, purpose)) }
		}})
	registerEmptyValueInput(emptyValueInput{fn: "HasActiveMFAStepUp", input: "grant.expires_at", baseline: foAllow, blanks: evTimes,
		world: func(t *testing.T, b *evBlank) func() foOutcome {
			f := newFOAuthFixture(t)
			g := &models.MFAStepUpGrant{UserID: f.user.ID, Purpose: models.MFAStepUpPurposeReauth, ExpiresAt: time.Now().Add(time.Hour)}
			require.NoError(t, f.real.CreateMFAStepUpGrant(context.Background(), g))
			if !evSet(t, f.db(), b, &models.MFAStepUpGrant{}, g.ID, "expires_at") {
				return nil
			}
			return foHasStepUp(f).op
		}})

	registerEmptyValueInput(emptyValueInput{fn: "CheckSecretPermission", input: "secretID", baseline: foAllow, blanks: evIDs,
		world: func(t *testing.T, b *evBlank) func() foOutcome {
			return evCheckPermission(t, false, nil, "", func(sid uint) (uint, uint, PermissionLevel) { return evID(b, sid), foMember, PermissionRead })
		}})
	registerEmptyValueInput(emptyValueInput{fn: "CheckSecretPermission", input: "userID", baseline: foAllow, blanks: evIDs,
		world: func(t *testing.T, b *evBlank) func() foOutcome {
			return evCheckPermission(t, false, nil, "", func(sid uint) (uint, uint, PermissionLevel) { return sid, evID(b, foMember), PermissionRead })
		}})
	// A read-only ACL grant refuses write; a blank requirement must not be read as
	// "nothing required". (The owner holds every level, so the owner fixture cannot
	// tell a blank from a real requirement.)
	registerEmptyValueInput(emptyValueInput{fn: "CheckSecretPermission", input: "requiredPermission", baseline: foDeny, blanks: evStrings,
		world: func(t *testing.T, b *evBlank) func() foOutcome {
			return evCheckPermission(t, true, nil, "", func(sid uint) (uint, uint, PermissionLevel) {
				return sid, foMember, PermissionLevel(evStr(b, string(PermissionWrite)))
			})
		}})
	registerEmptyValueInput(emptyValueInput{fn: "CheckSecretPermission", input: "acl.permissions", baseline: foAllow, blanks: evStrings,
		world: func(t *testing.T, b *evBlank) func() foOutcome {
			return evCheckPermission(t, true, b, "permissions", func(sid uint) (uint, uint, PermissionLevel) { return sid, foMember, PermissionRead })
		}})
	registerEmptyValueInput(emptyValueInput{fn: "CheckSecretPermission", input: "acl.user_id", baseline: foAllow, blanks: evIDs,
		world: func(t *testing.T, b *evBlank) func() foOutcome {
			return evCheckPermission(t, true, b, "user_id", func(sid uint) (uint, uint, PermissionLevel) { return sid, foMember, PermissionRead })
		}})
}
