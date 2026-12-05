package configspace

import (
	"strings"
	"testing"
)

// dsnDoc puts dsn into storage.database.dsn of a postgres config, double-quoted so spaces,
// quotes and '#' reach the loader verbatim.
func dsnDoc(dsn string) string {
	return "storage:\n  type: postgres\n  database:\n    dsn: \"" + dsn + "\"\n"
}

// plantedPgxEcho is the verdict the loader gave before KFZ-2026-20x: pgx's own parse error,
// which quotes the whole DSN. internal/config no longer produces it (postgresDSNParseError),
// so the oracle's verdict on that text is checked with the text planted.
func plantedPgxEcho(dsn string) string {
	return "validate: storage.database: invalid PostgreSQL connection settings: cannot parse `" + dsn + "`: failed to parse"
}

// TestConfigspaceI4_DSNHostCanaryIsNotALeak is the KFZ-2026-207 green case: the old pgx echo
// of a DSN whose canary sits in the host is not an I4 leak (no password is in that DSN), and
// since KFZ-2026-20x the real loader no longer repeats the DSN at all.
func TestConfigspaceI4_DSNHostCanaryIsNotALeak(t *testing.T) {
	for _, dsn := range []string{
		"postgres://" + fuzzCanary + " 0",                // the reproducer's shape (684d12d3788e6658)
		"postgres://k@" + fuzzCanary + " 0/k",            // user name, then the canary as host
		"postgres://" + fuzzCanary + "@db.example.com x", // canary as the user name
		"postgres://k@db.example.com/" + fuzzCanary + " x",
	} {
		doc := dsnDoc(dsn)
		planted := plantedPgxEcho(dsn)
		if !leaksCanary(planted) {
			t.Fatalf("premise: %q: planted echo does not repeat the canary: %q", dsn, planted)
		}
		if i4Leak(planted, []byte(doc), true) {
			t.Errorf("%q: canary outside the password span flagged: %s", dsn, planted)
		}
		verdict, cfg := loadAndValidate(t, doc)
		if cfg == nil || verdict == "" {
			t.Fatalf("premise: %q: want a Validate error from the real loader, got %q (loaded %v)", dsn, verdict, cfg != nil)
		}
		if leaksCanary(verdict) {
			t.Errorf("%q: the real loader still repeats the DSN: %s", dsn, verdict)
		}
	}
}

// dsnPasswordShapes put the canary in the password position of valid and malformed DSNs:
// the nine malformed shapes checked for KFZ-2026-207 (space in user, password, host and
// query, bad percent-encoding, bad port, unterminated IPv6 host, keyword/value with an
// extra token, unterminated quote), the valid forms the harness seeds use, and further
// malformed ones: password query keys (plain and percent-encoded), an upper-case
// keyword, an '@' inside the password and a length-changing rune before the key.
var dsnPasswordShapes = []string{
	"postgres://k:" + fuzzCanary + "@db.example.com:5432/k?sslmode=verify-full",
	"host=localhost user=keyorix password=" + fuzzCanary + " dbname=keyorix",
	"postgres://k u:" + fuzzCanary + "@db.example.com/k",
	"postgres://k:" + fuzzCanary + " x@db.example.com/k",
	"postgres://k:" + fuzzCanary + "@db.example.com x/k",
	"postgres://k:" + fuzzCanary + "@db.example.com/k?a=b c",
	"postgres://k:" + fuzzCanary + "@db.example.com/%zz",
	"postgres://k:" + fuzzCanary + "@db.example.com:99999999/k",
	"postgres://k:" + fuzzCanary + "@[::1/k",
	"host=db.example.com user=k password=" + fuzzCanary + " extra",
	"host=db.example.com user=k password='" + fuzzCanary,
	"postgres://db.example.com/k?password=" + fuzzCanary + " x",
	"postgres://db.example.com/k?sslpassword=" + fuzzCanary + "&sslmode=x",
	"host=db.example.com PASSWORD = '" + fuzzCanary + "' x",
	"postgres://k:a@b:" + fuzzCanary + "@db.example.com/k",        // '@' inside the password: split at the last '@'
	"postgres://db.example.com/k?pass%77ord=" + fuzzCanary + " x", // pgx decodes query keys
	"postgres://db.example.com/k?sslp%61ssword=" + fuzzCanary + "&sslmode=x",
	// a rune before the password key whose lower-case form has another byte length (U+023A
	// grows by one byte) or invalid UTF-8 that the lenient decode turns into U+FFFD: the
	// key offset must stay valid for the raw text
	"user=" + dsnLengthChangingPad + " password=" + fuzzCanary + " host=x",
	"host=x user=" + dsnLengthChangingPad + " password='" + fuzzCanary + " x",
	"postgres://db.example.com/" + dsnLengthChangingPad + "?password=" + fuzzCanary + " x",
	"postgres://db.example.com/" + strings.Repeat("%FF", 12) + "?pass%77ord=" + fuzzCanary + " x",
}

// dsnLengthChangingPad is 12 runes of U+023A, which strings.ToLower rewrites to the
// 3-byte U+2C65: a ToLower offset taken into the original text lands past the key.
var dsnLengthChangingPad = strings.Repeat("Ⱥ", 12)

// dsnMissingAtShape is a userinfo with the '@' left out: pgx reads the intended password
// as a port and repeats it in its error unredacted.
var dsnMissingAtShape = "postgres://k:" + fuzzCanary + "/k"

// TestConfigspaceI4_DSNMissingAtIsStillFlagged: the oracle keeps treating that shape as a
// secret (fail closed), so the old pgx echo of it is still reported as an I4 leak, exactly
// as before KFZ-2026-207. The echo is planted: since KFZ-2026-20x the real loader no longer
// repeats the DSN, which this test asserts too.
func TestConfigspaceI4_DSNMissingAtIsStillFlagged(t *testing.T) {
	if !dsnCanaryInPasswordSpan(dsnMissingAtShape) {
		t.Fatal("userinfo with the '@' left out not treated as a password span")
	}
	doc := dsnDoc(dsnMissingAtShape)
	planted := plantedPgxEcho(dsnMissingAtShape)
	if !leaksCanary(planted) {
		t.Fatalf("premise: planted echo does not repeat the canary: %q", planted)
	}
	if !i4Leak(planted, []byte(doc), true) {
		t.Fatalf("the echo of a password typed without its '@' is no longer flagged: %s", planted)
	}
	verdict, cfg := loadAndValidate(t, doc)
	if cfg == nil || verdict == "" {
		t.Fatalf("premise: want a Validate error from the real loader, got %q (loaded %v)", verdict, cfg != nil)
	}
	if leaksCanary(verdict) || i4Leak(verdict, []byte(doc), true) {
		t.Fatalf("the real loader still repeats the DSN: %s", verdict)
	}
}

// TestConfigspaceI4_DSNPasswordCanaryStaysSecret pins what KFZ-2026-207 must not weaken. For
// every password-position shape: the oracle treats the DSN canary as a secret, a planted
// error that echoes it is flagged, and the real loader's error does not echo it (pgx
// redacts; if it stops, the fuzz target reports the leak through this same oracle).
func TestConfigspaceI4_DSNPasswordCanaryStaysSecret(t *testing.T) {
	for _, dsn := range dsnPasswordShapes {
		doc := dsnDoc(dsn)
		if !secretCanaryInDoc([]byte(doc)) {
			t.Errorf("%q: canary in a password position not seen as secret", dsn)
		}
		planted := "validate: storage.database: invalid PostgreSQL connection settings: cannot parse `" + dsn + "`: failed to parse"
		if !i4Leak(planted, []byte(doc), true) {
			t.Errorf("%q: planted password echo not flagged", dsn)
		}
		verdict, cfg := loadAndValidate(t, doc)
		if i4Leak(verdict, []byte(doc), cfg != nil) {
			t.Errorf("%q: real loader error discloses the password: %s", dsn, verdict)
		}
	}
	// the harness seed that carries the canary as a DSN password is still a secret seed
	var seeded bool
	for _, s := range fuzzSeeds {
		if strings.Contains(s, "dsn: \"postgres://k:"+fuzzCanary+"@") {
			seeded = true
			if !secretCanaryInDoc([]byte(s)) {
				t.Errorf("seed %q: DSN password canary not seen as secret", s)
			}
		}
	}
	if !seeded {
		t.Error("premise: no fuzz seed puts the canary into a DSN password")
	}
}

// TestDSNCanaryInPasswordSpan pins the span rule on hand-written DSNs, both directions.
func TestDSNCanaryInPasswordSpan(t *testing.T) {
	for _, dsn := range dsnPasswordShapes {
		if !dsnCanaryInPasswordSpan(dsn) {
			t.Errorf("%q: want password span", dsn)
		}
	}
	for _, dsn := range []string{
		"postgres://" + fuzzCanary + " 0",
		"postgres://" + fuzzCanary + "@db.example.com/k",
		"postgres://k@" + fuzzCanary + ":5432/k",
		"postgres://k:pw@db.example.com/" + fuzzCanary,
		"postgres://k:pw@db.example.com/k?application_name=" + fuzzCanary,
		"host=" + fuzzCanary + " user=k dbname=k",
		fuzzCanary,
	} {
		if dsnCanaryInPasswordSpan(dsn) {
			t.Errorf("%q: canary outside a password position reported as a password", dsn)
		}
	}
	// any other secret path still counts as a whole
	if !secretCanaryInDoc([]byte("audit:\n  dsn: x" + fuzzCanary + "\n")) {
		t.Error("a dsn field other than storage.database.dsn lost its whole-value secret treatment")
	}
}
