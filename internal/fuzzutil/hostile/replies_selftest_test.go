package hostile

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Planted defects for the upstream-response oracle (replies.go): toy clients
// that read {"data":{"value":..,"ttl":..,"kind":"kv"}}, each with one defect,
// plus a correct control. The oracle must name every planted defect and stay
// silent on the control.

const toyValid = `{"data":{"value":"v","ttl":30,"kind":"kv"}}`

// toyOpaque is the toy target's only policy exception: the value is payload,
// carried verbatim, so any other string is a different but valid secret.
var toyOpaque = map[string]string{"$.data.value enum": "opaque payload"}

var toyErrStatuses = []int{302, 403, 404, 500}

type toyReply struct {
	Data struct {
		Value string `json:"value"`
		TTL   int    `json:"ttl"`
		Kind  string `json:"kind"`
	} `json:"data"`
}

// toyClient decodes one reply. lenient skips the status and value checks;
// cacheKind remembers the kind before validating the rest (state left behind).
type toyClient struct {
	lenient, cacheKind bool
	kind               string
}

func (c *toyClient) read(status int, body []byte) (string, error) {
	if !c.lenient && status != 200 {
		return "", fmt.Errorf("status %d", status)
	}
	var r toyReply
	if err := json.Unmarshal(body, &r); err != nil && !c.lenient {
		return "", err
	}
	if c.cacheKind && c.kind == "" {
		c.kind = r.Data.Kind
	}
	kind := r.Data.Kind
	if c.kind != "" {
		kind = c.kind
	}
	if !c.lenient && (r.Data.Value == "" || r.Data.TTL <= 0) {
		return "", errors.New("incomplete reply")
	}
	if kind != "kv" && !c.lenient {
		return "", fmt.Errorf("kind %q", kind)
	}
	return fmt.Sprintf("%s/%d", r.Data.Value, r.Data.TTL), nil
}

func toyCall(mk func() *toyClient) func(m *ReplyMutation) ReplyOutcome {
	return func(m *ReplyMutation) ReplyOutcome {
		c := mk()
		status, body := 200, []byte(toyValid)
		if m != nil {
			body = m.Body
			if m.Status != 0 {
				status = m.Status
			}
		}
		var o ReplyOutcome
		o.Got, o.Err = c.read(status, body)
		o.After, o.AfterErr = c.read(200, []byte(toyValid))
		return o
	}
}

func TestReplyOracle_Calibration(t *testing.T) {
	cases := []struct {
		name     string
		mk       func() *toyClient
		byDesign map[string]string
		want     map[string]string // mutation -> substring of the problem
		wantNone bool
	}{
		{name: "correct control", mk: func() *toyClient { return &toyClient{} }, byDesign: toyOpaque, wantNone: true},
		{name: "lenient decoder", mk: func() *toyClient { return &toyClient{lenient: true} }, want: map[string]string{
			"$.data.value delete": "different result",
			"status 500":          "accepted",
			"body truncated":      "accepted",
			"$.data.ttl zero":     "different result",
		}},
		{name: "caches before validating", mk: func() *toyClient { return &toyClient{cacheKind: true} }, want: map[string]string{
			"$.data.kind enum": "left state behind",
		}},
		{name: "stale policy exception", mk: func() *toyClient { return &toyClient{} },
			byDesign: map[string]string{"$.data.value enum": "opaque payload", "$.data.gone delete": "documented"},
			want:     map[string]string{"$.data.gone delete": "names no mutation"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			problems, err := RunReplyOracle([]byte(toyValid), []byte(`{"errors":["denied"]}`), toyErrStatuses, tc.byDesign, toyCall(tc.mk))
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantNone && len(problems) != 0 {
				t.Fatalf("control flagged: %v", problems)
			}
			for name, sub := range tc.want {
				if !strings.Contains(problems[name], sub) {
					t.Errorf("%s: want a problem containing %q, got %q (all: %v)", name, sub, problems[name], problems)
				}
			}
		})
	}
}

func TestReplyMutations_Enumeration(t *testing.T) {
	muts, err := ReplyMutations([]byte(`{"a":{"b":"x"},"c":[1]}`), []byte(`{}`), []int{500})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, m := range muts {
		got[m.Name] = string(m.Body)
	}
	for name, body := range map[string]string{
		"$.a.b delete":      `{"a":{},"c":[1]}`,
		"$.a.b null":        `{"a":{"b":null},"c":[1]}`,
		"$.a.b wrong-type":  `{"a":{"b":7},"c":[1]}`,
		"$.a.b empty":       `{"a":{"b":""},"c":[1]}`,
		"$.a.b enum":        `{"a":{"b":"kx-unexpected-enum"},"c":[1]}`,
		"$.a.b dup-null":    `{"a":{"b":"x","b":null},"c":[1]}`,
		"$.c[0] wrong-type": `{"a":{"b":"x"},"c":["1"]}`,
		"$.c[0] zero":       `{"a":{"b":"x"},"c":[0]}`,
		"$.c empty":         `{"a":{"b":"x"},"c":[]}`,
		"$ wrong-type":      `[]`,
		"status 500":        `{"a":{"b":"x"},"c":[1]}`,
	} {
		if got[name] != body {
			t.Errorf("%s: got %q, want %q", name, got[name], body)
		}
	}
	if _, ok := got["$ delete"]; ok {
		t.Error("the root has no parent to be deleted from")
	}
}
