package coretests

import (
	"reflect"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// fieldsMatching returns the names of the exported fields of v's struct type
// that match re and are not allowed by ok.
func fieldsMatching(v any, re *regexp.Regexp, ok func(name string) bool) []string {
	var out []string
	rt := reflect.TypeOf(v)
	for i := 0; i < rt.NumField(); i++ {
		n := rt.Field(i).Name
		if re.MatchString(n) && !ok(n) {
			out = append(out, n)
		}
	}
	return out
}

var (
	p7Credential = regexp.MustCompile(`(?i)password|passwd|secret|hash|mfa|totp|webauthn|passkey|login|session|email`)
	p9Machine    = regexp.MustCompile(`(?i)machine`)
)

func p7Check(v any) []string {
	return fieldsMatching(v, p7Credential, func(string) bool { return false })
}

// P9: a field naming a machine on an invitation may only record the inviter.
func p9Check(v any) []string {
	return fieldsMatching(v, p9Machine, func(n string) bool { return len(n) >= 9 && n[:9] == "InvitedBy" })
}

// P7 (P-023:34): a machine identity has no password, MFA or UI login: its row
// carries no credential, second-factor, login or email field to log in with.
func TestP7_MachineIdentityHasNoPasswordMFAOrLogin(t *testing.T) {
	t.Parallel()
	assert.Empty(t, p7Check(models.MachineIdentity{}), "MachineIdentity must carry no login credential field")

	// The mutation: the same checker flags a model that did grow a password and MFA.
	type wrongMachine struct {
		ID           uint
		Name         string
		PasswordHash string
		TOTPSecret   string
		LastLoginAt  *time.Time
	}
	assert.ElementsMatch(t, []string{"PasswordHash", "TOTPSecret", "LastLoginAt"}, p7Check(wrongMachine{}))
}

// P9 (P-023:94,145): machines are not invited. An invitation addresses an email
// and the only machine-named field on it is the inviter, never the invitee.
func TestP9_MachinesAreNotInvited(t *testing.T) {
	t.Parallel()
	assert.Empty(t, p9Check(models.ProjectInvitation{}), "ProjectInvitation may name a machine only as the inviter")
	_, hasEmail := reflect.TypeOf(models.ProjectInvitation{}).FieldByName("Email")
	assert.True(t, hasEmail, "an invitation is addressed to an email")

	// The mutation: a model with an invitee machine reference is flagged.
	type wrongInvitation struct {
		Email             string
		InvitedByMachine  uint
		MachineIdentityID uint
	}
	assert.Equal(t, []string{"MachineIdentityID"}, p9Check(wrongInvitation{}))
}
