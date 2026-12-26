package rotation

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// commitOrderViolation is the INV-ROTATION-commit-before-delete oracle over a call log
// ("create" / "commit" / "delete:<id>"). It returns "" when the log is legal:
//   - a delete before the first "commit" is allowed only for a positively Inactive key that
//     was evicted before the "create" (the at-cap path);
//   - after a commit that returned an error, the only delete allowed is the created key;
//   - with no commit at all (the create reply was unreadable, issue #5919), the only delete
//     allowed after the "create" is the created key, newID.
//
// commitFailed says whether the commit callback returned an error.
func commitOrderViolation(calls []string, inactive map[string]bool, newID string, commitFailed bool) string {
	create := slices.Index(calls, "create")
	commit := slices.Index(calls, "commit")
	for i, c := range calls {
		id, isDelete := strings.CutPrefix(c, "delete:")
		if !isDelete {
			continue
		}
		switch {
		case commit < 0 || i < commit:
			if create >= 0 && i > create {
				if commit < 0 && id == newID {
					continue
				}
				return fmt.Sprintf("%s ran after create and before commit", c)
			}
			if !inactive[id] {
				return fmt.Sprintf("%s ran before commit and the key is not Inactive", c)
			}
		case commitFailed && id != newID:
			return fmt.Sprintf("%s ran after a failed commit; only the new key %s may be deleted", c, newID)
		}
	}
	return ""
}

// INV-ROTATION-commit-before-delete: over every scenario the executor can reach, no
// DeleteAccessKey runs before a successful commit, except the at-cap Inactive eviction.
func TestAWSIAMCommitOrder_NoDeleteBeforeCommit(t *testing.T) {
	active := func(id string) iamtypes.AccessKeyMetadata { return evictKey(id, iamtypes.StatusTypeActive) }
	inact := func(id string) iamtypes.AccessKeyMetadata { return evictKey(id, iamtypes.StatusTypeInactive) }
	cases := []struct {
		name      string
		keys      []iamtypes.AccessKeyMetadata
		createErr error
		deleteErr map[string]error
		commitErr error
	}{
		{name: "no prior keys", keys: nil},
		{name: "one prior", keys: []iamtypes.AccessKeyMetadata{active("AKIAA")}},
		{name: "one prior, commit fails", keys: []iamtypes.AccessKeyMetadata{active("AKIAA")}, commitErr: errors.New("store")},
		{name: "one prior, create fails", keys: []iamtypes.AccessKeyMetadata{active("AKIAA")}, createErr: errors.New("create")},
		{name: "prior delete fails", keys: []iamtypes.AccessKeyMetadata{active("AKIAA")}, deleteErr: map[string]error{"AKIAA": errors.New("denied")}},
		{name: "at cap inactive+active", keys: []iamtypes.AccessKeyMetadata{active("AKIAA"), inact("AKIAI")}},
		{name: "at cap, commit fails", keys: []iamtypes.AccessKeyMetadata{active("AKIAA"), inact("AKIAI")}, commitErr: errors.New("store")},
		{name: "at cap, create fails", keys: []iamtypes.AccessKeyMetadata{active("AKIAA"), inact("AKIAI")}, createErr: errors.New("create")},
		{name: "at cap both inactive", keys: []iamtypes.AccessKeyMetadata{inact("AKIAI1"), inact("AKIAI2")}},
		{name: "at cap both active", keys: []iamtypes.AccessKeyMetadata{active("AKIAA"), active("AKIAB")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &commitFakeIAM{keys: tc.keys, createErr: tc.createErr, deleteErr: tc.deleteErr}
			_, _ = f.run(commitExec(f), tc.commitErr)
			inactive := map[string]bool{}
			for _, k := range tc.keys {
				if k.Status == iamtypes.StatusTypeInactive {
					inactive[*k.AccessKeyId] = true
				}
			}
			assert.Empty(t, commitOrderViolation(f.calls, inactive, "AKIANEW", tc.commitErr != nil), "calls: %v", f.calls)
		})
	}
}

// The oracle must go red on the mistakes it exists to catch.
func TestAWSIAMCommitOrder_OracleFlagsPlantedMutants(t *testing.T) {
	inactive := map[string]bool{"AKIAI": true}
	mutants := map[string][]string{
		"delete prior before commit":        {"create", "delete:AKIAA", "commit"},
		"delete prior, commit never ran":    {"create", "delete:AKIAA"},
		"active key evicted at cap":         {"delete:AKIAA", "create", "commit"},
		"inactive deleted after create":     {"create", "delete:AKIAI", "commit"},
		"prior deleted after failed commit": {"create", "commit", "delete:AKIAA"},
		"new key deleted, then committed":   {"create", "delete:AKIANEW", "commit"},
		"new and prior deleted, no commit":  {"create", "delete:AKIANEW", "delete:AKIAA"},
	}
	for name, calls := range mutants {
		t.Run(name, func(t *testing.T) {
			failed := name == "prior deleted after failed commit"
			require.NotEmpty(t, commitOrderViolation(calls, inactive, "AKIANEW", failed))
		})
	}
	legal := []string{"delete:AKIAI", "create", "commit", "delete:AKIAA"}
	assert.Empty(t, commitOrderViolation(legal, inactive, "AKIANEW", false))
	assert.Empty(t, commitOrderViolation([]string{"create", "delete:AKIANEW"}, inactive, "AKIANEW", false),
		"removing only the created key when nothing was committed is legal")
}
