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
