package quote

import (
	"regexp"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil"
)

// FuzzAzureRefValidation fuzzes ValidateAzureRef, the pure security check extracted from
// AzureAppSecretExecutor.GenerateUpstream (internal/rotation/azure.go). It is a NEW,
// additional pure fuzz target — not a 1:1 move of internal/rotation's own
// FuzzAzureGenerateUpstreamRef, which STAYS in package rotation because it also exercises
// GenerateUpstream's real Microsoft Graph client interaction via a fake, an I/O-shaped
// test that cannot become leaf-package-pure without dropping that coverage. See azure.go's
// doc comment on the finding this guards: "ref is interpolated into the Graph URL
// path... a crafted ref that begins with an allowed prefix (e.g.
// '<allowed-guid>/../<victim-guid>') could path-traverse to a different application and
// defeat allowed_refs."
//
// Invariants: (a) never panics/hangs; (b) any ref containing a path/query metacharacter
// ("/?#%") is always rejected with a non-nil error, regardless of allowedRefs content —
// the same property FuzzAzureGenerateUpstreamRef checks at the GenerateUpstream level,
// checked here at the pure-validation level instead; (c) a ref is accepted only if it is
// a bare GUID (8-4-4-4-12 hex), checked against an independent regexp.
func FuzzAzureRefValidation(f *testing.F) {
	bareGUID := regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	f.Add(guidA, "11111111-")
	f.Add(guidA, guidA)
	f.Add(guidB, "11111111-")
	f.Add(guidA+"/../"+guidB, "11111111-")
	f.Add(guidA+" ", "11111111-")
	f.Add(guidA+"\n", "11111111-")
	f.Add("app-123", "app-")
	f.Add("app-1/../victim-2", "app-")
	f.Add("app-1/../../etc/passwd", "app-")
	f.Add("app-1?x=1", "app-")
	f.Add("app-1#frag", "app-")
	f.Add("app-1%2e%2e%2fvictim", "app-")
	f.Add("", "app-")
	f.Add("app-", "app-")
	f.Add(strings.Repeat("app-1/", 50)+"victim", "app-")
	f.Add("app-123", "")
	f.Add(guidA, "")              // a valid GUID with no allowed_refs at all: refused (fail-closed)
	f.Add("myapp2", "myapp")      // shares the prefix but not a boundary: refused
	f.Add("myapp-2", "myapp")     // '-' is a boundary: accepted
	f.Add("myapp", "myapp")       // exact entry: accepted
	f.Add("myapp\u00e9", "myapp") // a non-ASCII byte is not a boundary: refused
	f.Add("app_2", "app_")        // the entry's own last byte delimits: accepted
	f.Add("other", "myapp,other") // second entry matches
	f.Add("anything", ",")        // only empty entries: refused
	f.Add("a.b", "a,b")           // '.' boundary after the first entry

	f.Fuzz(func(t *testing.T, ref, allowedRefsCSV string) {
		var allowedRefs []string
		if allowedRefsCSV != "" {
			allowedRefs = strings.Split(allowedRefsCSV, ",")
		}

		var err error
		fuzzutil.Guard(t.Fatalf, "ValidateAzureRef", func() { err = ValidateAzureRef("test-backend", ref, allowedRefs) })

		if strings.ContainsAny(ref, "/?#%") && err == nil {
			t.Fatalf("ValidateAzureRef accepted a ref containing a path/query metacharacter: %q", ref)
		}

		// Independent verdict, in both directions. A ref is accepted exactly when it is
		// non-empty, a bare GUID, the allowlist is not empty, and some
		// non-empty entry equals it or is a prefix of it that ends at a boundary: the
		// entry's own last byte, or the ref's next byte, is an ASCII non-alphanumeric.
		alnum := func(b byte) bool {
			return b >= 0x80 || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		}
		want := ref != "" && bareGUID.MatchString(ref) && len(allowedRefs) > 0
		if want {
			ok := false
			for _, p := range allowedRefs {
				if p == "" {
					continue
				}
				if ref == p || (strings.HasPrefix(ref, p) && (!alnum(p[len(p)-1]) || !alnum(ref[len(p)]))) {
					ok = true
				}
			}
			want = ok
		}
		if (err == nil) != want {
			t.Fatalf("ValidateAzureRef(%q, %q) err = %v, independent verdict accept = %v", ref, allowedRefs, err, want)
		}
	})
}
