package rotation

// Shared pieces of the hostile delete-ordering targets (FuzzGCPServiceAccountRotateHostileIAM,
// FuzzAzureAppRotateHostileGraph): an order log of the requests the backend received and
// the delivery check the delete oracles rest on. The harness's own per-route records carry
// no request path or body and no cross-route order, so the targets log those themselves.

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

type rotOp struct {
	kind   string // list | create | delete
	target string // what a delete names (GCP: request path; Azure: keyId)
}

type rotOpLog struct {
	mu  sync.Mutex
	ops []rotOp
}

func (l *rotOpLog) add(kind, target string) {
	l.mu.Lock()
	l.ops = append(l.ops, rotOp{kind, target})
	l.mu.Unlock()
}

func (l *rotOpLog) snapshot() []rotOp {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]rotOp(nil), l.ops...)
}

// lastIntact returns the body of the LAST exchange on route if it was a whole 200 with no
// redirect (the executors' SDKs and client retry; only what the executor finally acted
// on counts). It is false when the route was never served.
func lastIntact(h *hostile.Harness, route string) ([]byte, bool) {
	recs := h.Served(route)
	if len(recs) == 0 {
		return nil, false
	}
	s := recs[len(recs)-1]
	if !s.Complete || s.Status != 200 || s.Redirect != 0 || s.Followed {
		return nil, false
	}
	return s.Seen, true
}

// jsonObject decodes b as one JSON object with exact (case-sensitive) member names; encoding/json's
// struct decoding folds case, which would let {"name":"a","NAME":null} read two ways.
func jsonObject(b []byte) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil || m == nil {
		return nil, false
	}
	return m, true
}

// jsonString decodes raw as a non-null JSON string.
func jsonString(raw json.RawMessage) (string, bool) {
	var s *string
	if json.Unmarshal(raw, &s) != nil || s == nil {
		return "", false
	}
	return *s, true
}

// rotationProgram splits the fuzz input: the first byte picks the scenario, the rest is
// the hostile program (every byte string is valid; empty is the pristine control).
func rotationProgram(in []byte, scenarios int) (int, hostile.Program) {
	if len(in) == 0 {
		return 0, hostile.Decode(nil)
	}
	return int(in[0]) % scenarios, hostile.Decode(in[1:])
}

// rotationCallTimeout is the call deadline for a hostile program. The harness default (500 ms)
// cuts short the two kinds of program whose known findings are allocation findings: an
// oversized list (hundreds of megabytes handled entry by entry) and a gzip bomb (the SDK's
// inflate). On a loaded or -race runner the call hits the deadline before the allocation
// reaches the O4 limit and the finding stops reproducing. Every other program keeps the
// default, so a real hang is still caught fast. The largest oversized list drives the GCP
// executor through ~60000 backend requests (about 7 s on a laptop, 45 s on the coverage
// runner), so it gets a longer deadline than the gzip bomb.
//
// A wire fault (hostile.Program.Fault: reset, hang, garbage, slow-drip, ...) means the body
// never arrives whole, so there is no allocation to wait for: such a program keeps the
// default deadline. Without this a slow-drip of an oversized list (15 ms per byte) can only
// end at the 120 s deadline, which stalls the fuzz worker for two minutes per input.
func rotationCallTimeout(p hostile.Program) time.Duration {
	if p.Fault > 0 {
		return 0
	}
	if p.Enc == 2 {
		return 30 * time.Second
	}
	for _, o := range p.Ops {
		if o.Code%15 == 7 { // oversized list / object (hostile.applyOp)
			return 120 * time.Second
		}
	}
	return 0
}

func seedRotation(f *testing.F, scenarios int, progs []hostile.Program) {
	f.Add([]byte{})
	for sc := range scenarios {
		for _, p := range progs {
			f.Add(append([]byte{byte(sc)}, hostile.Encode(p)...))
		}
	}
}
