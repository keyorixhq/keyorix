package rotation

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil"
)

// FuzzAzureGenerateUpstreamRef fuzzes the ref interpolated into the Microsoft
// Graph URL path by AzureAppSecretExecutor.GenerateUpstream (azure.go), the
// executor whose own doc comment documents the exact bug this campaign already
// found and fixed here: "ref is interpolated into the Graph URL path... a
// crafted ref that begins with an allowed prefix (e.g.
// '<allowed-guid>/../<victim-guid>') could path-traverse to a different
// application and defeat allowed_refs." GenerateUpstream now rejects any
// path/query metacharacter up front (strings.ContainsAny(ref, "/?#%")) before
// the ref ever reaches url.PathEscape / the Graph client.
//
// This fuzzes the same invariant the existing regression test
// (TestAzure_GenerateUpstream_Errors/"ref with path metacharacters rejected")
// checks for one fixed malicious ref, but over the whole input space: (a)
// GenerateUpstream must never panic, and (b) it must never let a ref containing
// one of those metacharacters reach the Graph client (fake.addedFor) — i.e.
// every ref that reaches the upstream call must be metacharacter-free.
func FuzzAzureGenerateUpstreamRef(f *testing.F) {
	// Seed corpus: a legitimate GUID-shaped ref, the exact path-traversal string
	// the existing regression test uses, and a handful of other metacharacter
	// shapes an attacker might try against the prefix allowlist.
	f.Add("11111111-2222-3333-4444-555555555555")
	f.Add("11111111-2222-3333-4444-555555555555/../victim-2")
	f.Add("11111111-2222-3333-4444-555555555555/../../etc/passwd")
	f.Add("11111111-2222-3333-4444-555555555555?x=1")
	f.Add("11111111-2222-3333-4444-555555555555#frag")
	f.Add("11111111-2222-3333-4444-555555555555%2e%2e%2fvictim")
	f.Add("")
	f.Add("11111111-")
	f.Add("victim-2") // outside the allowlist, no metacharacters
	f.Add("xapp-1")   // prefix not at the start
	f.Add("APP-1")    // case differs from the allowed prefix
	f.Add(" app-1")   // leading space
	f.Add(strings.Repeat("11111111-2222-3333-4444-555555555555/", 50) + "victim")

	f.Fuzz(func(t *testing.T, ref string) {
		fake := &fakeAzure{newSecret: "n3w-secret", existing: []string{"k1", "k2"}}
		e := azureWith(fake, "11111111-") // prefix allowlist an attacker might try to defeat

		var err error
		fuzzutil.Guard(t.Fatalf, "GenerateUpstream", func() { _, err = e.GenerateUpstream(context.Background(), ref) })

		if strings.ContainsAny(ref, "/?#%") {
			if err == nil {
				t.Fatalf("GenerateUpstream accepted a ref containing a path/query metacharacter: %q", ref)
			}
			if fake.addedFor != "" {
				t.Fatalf("a metacharacter-bearing ref reached the Graph client: ref=%q addedFor=%q", ref, fake.addedFor)
			}
			return
		}
		// No metacharacters: it may still be rejected by the allowed_refs prefix
		// check or the empty-ref check, but if it DID reach the upstream client,
		// the exact ref (unmodified) must be what was sent — never a mangled or
		// differently-scoped value.
		if fake.addedFor != "" && fake.addedFor != ref {
			t.Fatalf("Graph client received a different ref than was requested: requested=%q sent=%q", ref, fake.addedFor)
		}
		// Allowlist: a ref outside the "11111111-" prefix must be refused before any Graph call.
		if !strings.HasPrefix(ref, "11111111-") && (err == nil || fake.addedFor != "") {
			t.Fatalf("a ref outside the allowed prefix reached the upstream: ref=%q err=%v addedFor=%q", ref, err, fake.addedFor)
		}
		if err == nil {
			// Success must mean: the new secret was minted and EVERY prior key was revoked.
			if fake.addedFor != ref {
				t.Fatalf("GenerateUpstream succeeded for %q without minting a secret for it (addedFor=%q)", ref, fake.addedFor)
			}
			if got := strings.Join(fake.removed, ","); got != "k1,k2" {
				t.Fatalf("GenerateUpstream succeeded but prior keys removed = %q, want k1,k2 (old secret still live)", got)
			}
		}
		if fake.addedFor == ref && ref != "" {
			// Same ref, hostile Graph: a failed revoke must surface with the new secret
			// (never reported as a clean success), and an empty minted secret is an error.
			failing := &failRemoveAzure{fakeAzure: &fakeAzure{newSecret: "n3w-secret", existing: []string{"k1", "k2"}}}
			var secret string
			var rerr error
			fuzzutil.Guard(t.Fatalf, "GenerateUpstream.removeFail", func() {
				secret, rerr = azureWith2(failing, "11111111-").GenerateUpstream(context.Background(), ref)
			})
			var pe *PartialRotationError
			if rerr == nil || !errors.As(rerr, &pe) || pe.Value != "n3w-secret" || secret != "" || len(pe.Leftover) == 0 {
				t.Fatalf("revoke failure not reported as PartialRotationError carrying the new secret: secret=%q err=%v", secret, rerr)
			}
			empty := &fakeAzure{newSecret: "", existing: []string{"k1"}}
			if s2, eerr := azureWith(empty, "11111111-").GenerateUpstream(context.Background(), ref); eerr == nil {
				t.Fatalf("empty minted secret reported as success: %q", s2)
			}
			listFail := &fakeAzure{newSecret: "n3w-secret", listErr: errors.New("graph down")}
			if s3, lerr := azureWith(listFail, "11111111-").GenerateUpstream(context.Background(), ref); lerr == nil || listFail.addedFor != "" {
				t.Fatalf("list failure ignored: secret=%q err=%v addedFor=%q", s3, lerr, listFail.addedFor)
			}
		}
	})
}

// failRemoveAzure refuses to revoke the second prior key.
type failRemoveAzure struct{ *fakeAzure }

func (f *failRemoveAzure) RemovePassword(ctx context.Context, appID, keyID string) error {
	if keyID == "k2" {
		return errors.New("graph: revoke refused")
	}
	return f.fakeAzure.RemovePassword(ctx, appID, keyID)
}

func azureWith2(api azureGraphAPI, allowed ...string) *AzureAppSecretExecutor {
	e := NewAzureAppSecretExecutor("azure", allowed)
	e.newClient = func(context.Context) (azureGraphAPI, error) { return api, nil }
	return e
}
