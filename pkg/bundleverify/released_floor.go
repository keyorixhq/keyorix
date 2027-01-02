package bundleverify

import (
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// VerifiedReleasedAt returns the signed released_at of the last import recorded in destDir
// (its manifest record), and true only when that record's signature verifies against reg and
// the manifest carries a release date. `keyorix bundle import` never judges a licence at an
// earlier time (FABLE-INFOSEC-LICENSE-1 F3): a host that already staged a release cannot
// truthfully be running before that release was signed. A missing, unreadable, unsigned or
// forged record gives false, so it never raises the floor; it is not an error here (the
// import itself judges the record later and refuses what it must).
func VerifiedReleasedAt(destDir string, reg *trust.KeyRegistry) (time.Time, bool) {
	if destDir == "" || reg == nil {
		return time.Time{}, false
	}
	b, err := readFileNoFollow(destDir, manifestRecordName)
	if err != nil {
		return time.Time{}, false
	}
	var rec manifestRecord
	if json.Unmarshal(b, &rec) != nil {
		return time.Time{}, false
	}
	manifestBytes, err := base64.StdEncoding.DecodeString(rec.Manifest)
	if err != nil {
		return time.Time{}, false
	}
	sig, err := base64.StdEncoding.DecodeString(rec.Signature)
	if err != nil {
		return time.Time{}, false
	}
	if _, err := verifyManifestSignature(reg, manifestBytes, sig); err != nil {
		return time.Time{}, false
	}
	m, err := parseManifest(manifestBytes)
	if err != nil || m.ReleasedAt.IsZero() {
		return time.Time{}, false
	}
	return m.ReleasedAt, true
}

// RecordedReleaseFloor returns the release-date floor the external install-state record keeps
// for destDir (externalStateRecord.ReleaseFloor): the latest signed released_at of any import
// committed there while that record was kept. It lives outside destDir, so a user who can
// write destDir but not the install-state directory cannot lower it by swapping in the
// manifest record of an older, validly signed import, which VerifiedReleasedAt alone would
// accept (BUNDLE-DEST-ROLLBACK-1). The value is unsigned and is only ever used to RAISE a
// floor: a forged later date refuses a licence (fail closed), never grants one. false when no
// install-state directory is resolvable, no record exists, it cannot be read, or it carries no
// floor (written by an older CLI).
func RecordedReleaseFloor(destDir string) (time.Time, bool) {
	if destDir == "" {
		return time.Time{}, false
	}
	rec, _, ok, err := readExternalInstallRecord(destDir)
	if err != nil || !ok || rec.ReleaseFloor == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, rec.ReleaseFloor)
	if err != nil || t.IsZero() {
		return time.Time{}, false
	}
	return t.UTC(), true
}
