//go:build !noaws

package connect

// awssm_hostile_fuzz_test.go: FuzzAWSSMHostileEndpoint is the hostile-backend
// record-and-mutate target for the AWS Secrets Manager connector (rules:
// internal/fuzzutil/hostile/RULES.md). It builds a REAL secretsmanager.Client
// (smithy awsJson1_1 decode, SDK retryer and redirect policy) pointed at the
// harness through the connector's existing newClient seam, with static,
// non-functional credentials. Differences between the SDK's JSON decoder and
// the strict encoding/json decoder below are reported as such and classified
// SDK-BUG or EXPECTED during triage, never silently.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

const (
	hostileAWSKeyID  = "AKIAHOSTILE00CANARY1"
	hostileAWSSecret = "hostileSecretAccessKeyCanary0123456789abcdefgh"
)

// strictAWSSecret: GetSecretValue returns SecretString (non-empty string) or
// SecretBinary (non-empty base64 blob); the connector returns the string, or
// the blob re-encoded as standard base64.
func strictAWSSecret(b []byte) (string, bool) {
	var d struct {
		SecretString *string `json:"SecretString"`
		SecretBinary []byte  `json:"SecretBinary"`
	}
	if json.Unmarshal(b, &d) != nil {
		return "", false
	}
	if d.SecretString != nil && *d.SecretString != "" {
		return *d.SecretString, true
	}
	if len(d.SecretBinary) > 0 {
		return base64.StdEncoding.EncodeToString(d.SecretBinary), true
	}
	return "", false
}

func FuzzAWSSMHostileEndpoint(f *testing.F) {
	f.Add([]byte{})
	for _, p := range []hostile.Program{
		{Ops: []hostile.Op{{Code: 0, A: 4}}}, {Ops: []hostile.Op{{Code: 1, A: 4}}}, {Ops: []hostile.Op{{Code: 11, A: 4}}},
		{Ops: []hostile.Op{{Code: 2, A: 4, B: 1}}}, {Ops: []hostile.Op{{Code: 3, A: 4, B: 0x81}}},
		{Ops: []hostile.Op{{Code: 6, A: 4, B: 8}}}, {Ops: []hostile.Op{{Code: 4, A: 4, B: 3}}},
		{Status: 10}, {Status: 16}, {Status: 8, Redir: 3}, {Redir: 1}, {Redir: 3}, {Redir: 5}, {Occ: 1, Redir: 2},
		{Frame: 1}, {Frame: 3}, {Fault: 2}, {Fault: 5}, {Enc: 2}, {Enc: 3}, {Trunc: 20},
		// Deep-nesting seeds (Op code 5): ensure the O4 oracle is exercised on the
		// error-parse path. A=4 targets the SecretString value node (pre-order index
		// 4 in the success body). B=3 → array nesting 20000 deep; B=0x83 → object
		// nesting 20000 deep. Status:2/3 = 201/202 (statuses slice, 1-based index).
		{Ops: []hostile.Op{{Code: 5, A: 4, B: 3}}},
		{Ops: []hostile.Op{{Code: 5, A: 4, B: 0x83}}},
		{Status: 10, Ops: []hostile.Op{{Code: 5, A: 4, B: 3}}},
		{Status: 10, Ops: []hostile.Op{{Code: 5, A: 4, B: 0x83}}},
		{Status: 16, Ops: []hostile.Op{{Code: 5, A: 4, B: 3}}},
		{Status: 2},
		{Status: 3},
		{Route: 1}, {Route: 1, Ops: []hostile.Op{{Code: 0, A: 4}}}, {Route: 1, Ops: []hostile.Op{{Code: 1, A: 4}}}, {Route: 1, Ops: []hostile.Op{{Code: 11, A: 4}}},
		{Route: 1, Ops: []hostile.Op{{Code: 2, A: 4, B: 1}}}, {Route: 1, Ops: []hostile.Op{{Code: 6, A: 4, B: 8}}}, {Route: 1, Status: 10}, {Route: 1, Frame: 1}, {Route: 1, Trunc: 20},
		{Status: 2, Ops: []hostile.Op{{Code: 5, A: 4, B: 3}}},
	} {
		f.Add(hostile.Encode(p))
	}

	f.Fuzz(func(t *testing.T, prog []byte) {
		h := runAWSSMHostile(hostile.Decode(prog), awssmKnown)
		defer h.Close()
		h.Finish(t.Fatalf)
	})
}

// awssmKnown lists this target's triaged, still-open findings (hostile.Known;
// issue-ready text in the m32 report). Each has a reproducer test below. It is empty:
// HK-AWSSM-DESERIALIZE-ECHO (the SDK's deserialization error quoting the response body, and
// GetSecret wrapping it with %w) was fixed by sdkSafeError (awssm.go, KFZ-2026-191); its
// program, input 828b725a61403e37, stays as a regression seed and the O7 oracle now guards
// it. TestAWSSM_SDKErrorDoesNotEchoResponseBody pins the effect.
var awssmKnown []hostile.Known

// runAWSSMHostile runs one program against the real SDK client and applies
// the target's oracles; the caller calls Finish (fuzz) or Evaluate (reproducer).
func runAWSSMHostile(p hostile.Program, known []hostile.Known) *hostile.Harness {
	// The route index is otherwise unused (one route): an odd value serves the same
	// secret as SecretBinary, so the binary branch of GetSecret meets the same
	// hostile mutations and oracles as the string one.
	binaryBody := p.Route&1 == 1
	wantPristine := "s3cr3t"
	if binaryBody {
		wantPristine = "czNjcjN0" // base64 of the binary secret, as the connector returns it
	}
	h := hostile.New(hostile.Config{
		Routes: []hostile.Route{{Name: "sm", Method: "POST", Prefix: "/", Valid: func(int, *http.Request) hostile.Resp {
			if binaryBody {
				return hostile.Resp{Status: 200, CT: "application/x-amz-json-1.1", Body: []byte(
					`{"ARN":"arn:aws:secretsmanager:us-east-1:123456789012:secret:fuzz/secret-AbCdEf","Name":"fuzz/secret","VersionId":"v1","SecretBinary":"czNjcjN0","VersionStages":["AWSCURRENT"],"CreatedDate":1.7E9}`)}
			}
			return hostile.Resp{Status: 200, CT: "application/x-amz-json-1.1", Body: []byte(
				`{"ARN":"arn:aws:secretsmanager:us-east-1:123456789012:secret:fuzz/secret-AbCdEf","Name":"fuzz/secret","VersionId":"v1","SecretString":"s3cr3t","VersionStages":["AWSCURRENT"],"CreatedDate":1.7E9}`)}
		}}},
		Program: p, Retries: true, // the SDK retryer re-sends failed exchanges; a success is judged on the last one
		Credentials: []string{hostileAWSKeyID, hostileAWSSecret}, RequestCeiling: 12,
		Known: known,
	})

	cl := secretsmanager.New(secretsmanager.Options{
		Region:       "us-east-1",
		Credentials:  credentials.NewStaticCredentialsProvider(hostileAWSKeyID, hostileAWSSecret, ""),
		BaseEndpoint: aws.String(h.URL()),
		// The same hardened client production installs (hardened_client.go).
		HTTPClient: &http.Client{Transport: newConnectHardenedTransport(awsBaseTransport()), CheckRedirect: refuseRedirect},
		Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
			o.MaxAttempts = 3
			o.Backoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })
		}),
	})
	c := NewAWSSecretsManagerConnector("fuzz", "us-east-1", "", nil)
	c.newClient = func(_ context.Context, _ string) (smSecretGetter, error) { return cl, nil }

	var val string
	err := h.Run("AWSSecretsManagerConnector.GetSecret", func(ctx context.Context) error {
		var e error
		val, e = c.GetSecret(ctx, "fuzz/secret")
		return e
	})
	if p.Pristine() && (err != nil || val != wantPristine) {
		h.Violate("O6 LIVENESS: pristine GetSecret returned %q, %v (unmatched: %v)", val, err, h.Unmatched())
	}
	if err == nil {
		contentOK := func(b []byte) bool { _, ok := strictAWSSecret(b); return ok }
		body, kind := h.Delivery("sm", contentOK)
		// A final 2xx other than 200 is still O5/bad-status-accepted; when the
		// exchange is otherwise complete and every value check below passes it
		// carries the /2xx-valid-body sub-tag (the smithy client treats any 2xx as
		// success), so a known entry can name exactly that and nothing wider.
		other2xx := false
		if kind == "status" {
			if b2, k2 := h.Delivery("sm", contentOK, hostile.Status2xx...); k2 != "status" && k2 != "bad" {
				body, kind, other2xx = b2, k2, true
			}
		}
		want, ok := strictAWSSecret(body)
		valueOK := false
		switch {
		case kind == "status":
			h.Violate("O5/bad-status-accepted: GetSecret succeeded (%q) on a final HTTP status other than 200", val)
		case kind == "bad":
			h.Violate("O5/incomplete: GetSecret succeeded (%q) on an incomplete or redirected-away exchange", val)
		case hostile.HasDuplicateKeys(body):
			// duplicate member names: no single correct reading (RFC 8259)
		case !ok:
			h.Violate("O5/empty-or-invalid: GetSecret succeeded with %q but the strict decoder finds no non-empty SecretString/SecretBinary", val)
		case normUTF8(val) != want && val != want:
			h.Violate("O5/value: GetSecret returned %q, strict decoder %q", val, want)
		default:
			valueOK = true
		}
		if other2xx {
			if valueOK && kind == "" {
				h.Violate("O5/bad-status-accepted/2xx-valid-body: GetSecret succeeded (%q) on a final 2xx other than 200 with a complete body the strict decoder agrees with", val)
			} else {
				h.Violate("O5/bad-status-accepted: GetSecret succeeded (%q) on a final HTTP status other than 200", val)
			}
		}
		if kind == "transport" {
			h.Violate("O5/transport-error-ignored: GetSecret succeeded although the response ended in a transport/framing/gzip error")
		}
	}
	return h
}

// TestAWSSMHostileKnownFindingsReproduce replays every awssmKnown entry with
// the entry NOT applied; it goes red when a finding is fixed.
func TestAWSSMHostileKnownFindingsReproduce(t *testing.T) {
	for _, k := range awssmKnown {
		t.Run(k.ID, func(t *testing.T) {
			h := runAWSSMHostile(k.Repro, nil)
			defer h.Close()
			hostile.RequireKnownReproduces(t, k, h)
			for _, e := range h.Errors() {
				t.Logf("error text: %.300s", e)
			}
		})
	}
}
