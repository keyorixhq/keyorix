package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core/rules"
)

// KVALUSE-1 pair: rules.SanitizeReturnTo (validator) versus the Location header
// writer AuthHandler.redirectFragment (consumer, the real function).
//
// The existing FuzzReturnToOpenRedirectDifferential resolves the accepted value
// as a reference against the app origin. This target drives the real writer and
// reads the facts back out of the Location it emitted:
//   - exactly one Location, and it parses;
//   - scheme, host and path are those of the operator base URL (the value never
//     leaks out of the fragment);
//   - the fragment parses as a query string and its "return_to" equals the
//     accepted value byte for byte (no second parameter, no truncation).
//
// What this does NOT verify: what the browser or the SPA does with the value
// afterwards (web/src reads the fragment and navigates; that parser is not Go);
// the base URL (operator configured, a fixed value here); whether the value is
// really in-app once the SPA joins it (see the existing differential and the
// runbook).

const returnToBase = "https://keyorix.example.test/auth/complete"

type locationWriter func(w http.ResponseWriter, r *http.Request, base string, v url.Values)

func realLocationWriter(w http.ResponseWriter, r *http.Request, base string, v url.Values) {
	(&AuthHandler{}).redirectFragment(w, r, base, v)
}

// returnToLocationDifferential returns a description of the first fact that the
// writer changed, or "" when all facts hold.
func returnToLocationDifferential(write locationWriter, s string) string {
	got := rules.SanitizeReturnTo(s)
	if got == "" {
		return ""
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	v := url.Values{}
	v.Set("return_to", got)
	write(rec, req, returnToBase, v)
	locs := rec.Result().Header.Values("Location")
	if len(locs) != 1 {
		return "location header count != 1"
	}
	u, err := url.Parse(locs[0])
	if err != nil {
		return "Location does not parse: " + err.Error()
	}
	b, _ := url.Parse(returnToBase)
	if u.Scheme != b.Scheme || u.Host != b.Host || u.Path != b.Path || u.RawQuery != "" {
		return "Location scheme/host/path/query differs from the operator base"
	}
	fv, err := url.ParseQuery(u.EscapedFragment())
	if err != nil {
		return "fragment does not parse as a query: " + err.Error()
	}
	if len(fv) != 1 || len(fv["return_to"]) != 1 || fv.Get("return_to") != got {
		return "fragment return_to is not the accepted value alone"
	}
	return ""
}

var returnToLocationSeeds = []string{
	"/app/home", "/a?b=c&return_to=//evil.test", "/a#frag", "/a%23b", "/a b", "/a\tb",
	"//evil.test", "/\\evil.test", "/%2f%2fevil.test", "/a&x=1", "/a;b", "/ x", "/a\r\nX: y",
}

func FuzzValidateUseReturnToLocation(f *testing.F) {
	for _, s := range returnToLocationSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if d := returnToLocationDifferential(realLocationWriter, s); d != "" {
			t.Fatalf("VALIDATE-USE return_to/Location: %s (value not logged)", d)
		}
	})
}

// plantedRawLocation writes return_to unencoded into the fragment: a different
// serialiser from the real one. An accepted value carrying '&' or '#' then
// changes the fragment's key set.
func plantedRawLocation(w http.ResponseWriter, r *http.Request, base string, v url.Values) {
	http.Redirect(w, r, base+"#return_to="+v.Get("return_to"), http.StatusFound)
}

func TestValidateUseReturnToLocation_SeedsGreenOnRealWriter(t *testing.T) {
	for _, s := range returnToLocationSeeds {
		if d := returnToLocationDifferential(realLocationWriter, s); d != "" {
			t.Errorf("seed %q: %s", s, d)
		}
	}
}

func TestValidateUseReturnToLocation_RedProofPlantedWriter(t *testing.T) {
	caught := 0
	for _, s := range returnToLocationSeeds {
		if rules.SanitizeReturnTo(s) != "" && returnToLocationDifferential(plantedRawLocation, s) != "" {
			caught++
		}
	}
	if caught == 0 {
		t.Fatal("planted raw-fragment writer not caught: oracle is vacuous")
	}
}
