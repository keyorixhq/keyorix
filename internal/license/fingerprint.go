package license

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"strings"
	"sync"
)

// The licence fingerprint (FABLE-INFOSEC-LICENSE-1 F7): every replica judges its own licence
// file with its own license.deployment_id, so replicas behind one load balancer could grant a
// feature on one and refuse it on the next with nothing saying so. Each replica records the
// state of its licence and a hash of its token in system_metadata, and logs a WARNING when
// the recorded value stays different from its own.
//
// Rules, each enforced in Observe:
//   - A replica writes its fingerprint at start and whenever its own changes (a reloaded
//     licence file, a state that moved with time), by compare-and-set over what it read.
//   - It never warns at the moment it writes: the value it replaces may be a replica that is
//     gone, or one that has not reloaded the same new file yet.
//   - Otherwise it compares: a different value seen at two observations in a row (one
//     ClockMarkInterval apart) is logged once as a WARNING; agreement after a warning is
//     logged once. A rolling licence renewal, where every replica picks up the new file within
//     one interval, therefore logs nothing.
//   - The fingerprint never changes what the licence grants and a storage fault is logged,
//     never fatal. It carries the token's SHA-256, never the token.

// FingerprintKey is the system_metadata key of the shared licence fingerprint.
const FingerprintKey = "license_fingerprint"

// Fingerprint is what a replica records about the licence it runs.
type Fingerprint struct {
	State       State  `json:"state"`
	TokenSHA256 string `json:"token_sha256"` // hex SHA-256 of the token; "" when no token
}

// FingerprintOf is the fingerprint of token as evaluated to st.
func FingerprintOf(token string, st Status) Fingerprint {
	fp := Fingerprint{State: st.State}
	if t := strings.TrimSpace(token); t != "" {
		sum := sha256.Sum256([]byte(t))
		fp.TokenSHA256 = hex.EncodeToString(sum[:])
	}
	return fp
}

func (f Fingerprint) String() string {
	h := f.TokenSHA256
	if h == "" {
		h = "none"
	} else if len(h) > 12 {
		h = h[:12]
	}
	return "token sha256 " + h + ", state " + string(f.State)
}

// FingerprintKeeper records this replica's fingerprint and compares it with the shared one.
type FingerprintKeeper struct {
	store ClockMarkStore
	logf  func(format string, args ...any)

	mu      sync.Mutex
	written bool        // own has been recorded
	own     Fingerprint // the value this replica last recorded
	seen    string      // a differing stored value seen at the previous observation
	warned  string      // the differing stored value already warned about
}

// NewFingerprintKeeper returns a keeper over store that logs with log.Printf.
func NewFingerprintKeeper(store ClockMarkStore) *FingerprintKeeper {
	return newFingerprintKeeper(store, log.Printf)
}

func newFingerprintKeeper(store ClockMarkStore, logf func(string, ...any)) *FingerprintKeeper {
	return &FingerprintKeeper{store: store, logf: logf}
}

// Observe records own when it was never recorded or changed since, and otherwise compares it
// with the shared value (see the rules above). A storage fault is logged and returned.
func (k *FingerprintKeeper) Observe(ctx context.Context, own Fingerprint) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	raw, found, err := k.store.GetSystemMetadata(ctx, FingerprintKey)
	if err != nil {
		k.logf("License fingerprint: cannot read the shared licence fingerprint: %v", err)
		return err
	}
	var stored Fingerprint
	parsed := found && json.Unmarshal([]byte(raw), &stored) == nil
	if !k.written || own != k.own || !parsed {
		b, _ := json.Marshal(own) // two strings: cannot fail
		if _, err := k.store.CompareAndSetSystemMetadata(ctx, FingerprintKey, raw, found, string(b)); err != nil {
			k.logf("License fingerprint: cannot record this replica's licence (%s): %v", own, err)
			return err
		}
		// A lost swap means another replica wrote at the same moment: the next observation
		// compares with it.
		k.written, k.own, k.seen = true, own, ""
		return nil
	}
	if stored == own {
		if k.warned != "" {
			k.logf("License fingerprint: the replicas agree again on the licence (%s)", own)
		}
		k.seen, k.warned = "", ""
		return nil
	}
	if k.seen == raw && k.warned != raw {
		k.logf("WARNING: License: replicas disagree about the licence: this replica runs %s, another replica recorded %s. "+
			"Replicas with different licence files or license.deployment_id grant licensed features differently; "+
			"give every replica the same licence file and the same license.deployment_id", own, stored)
		k.warned = raw
	}
	k.seen = raw
	return nil
}
