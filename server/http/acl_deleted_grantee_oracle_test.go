// acl_deleted_grantee_oracle_test.go — OWNERSHIP-ORACLE-SHARE-1, found by the matrix in
// share_acl_oracle_test.go: POST /api/v1/secrets/{id}/acl by a project admin granting to
// a soft-deleted user answered 200 (an ACL row for a user who no longer exists) where a
// missing user and a non-member got 400 "not a member".
package http

import "testing"

// A grantee who is no longer a user is refused like any other non-member, and no
// secret.acl_granted event is written (requireSameAnswer asserts both).
func TestGrantSecretACL_DeletedGranteeIsNotAMember(t *testing.T) {
	forEachOracleBackend(t, func(t *testing.T, f *oracleFixture) {
		requireSameAnswer(t, map[string]oracleAnswer{
			"non-member": f.aclProbe(t, f.ownerTok, f.olgaP, f.ids["oscar"]),
			"missing":    f.aclProbe(t, f.ownerTok, f.olgaP, oracleMissingID),
			"deleted":    f.aclProbe(t, f.ownerTok, f.olgaP, f.ids["erin"]),
		})
	})
}
