package dsn

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// FuzzCheckLocalFileOptionsRefusesNamed turns the never-panic check into a refusal
// oracle. An admin_dsn is written by a project admin; an option that makes the driver
// read a file or use the server's own credentials must be refused however the admin
// spells it. The test builds a DSN that names one such option, spelled the way the
// drivers accept it (case, percent-escapes in URL forms, any pgx separator including \v,
// a quoted key, spaces around '='), and requires:
//
//   - CheckLocalFileOptions returns a *ForbiddenOptionError naming that option;
//   - RefusedLocalFileOptions lists the same option;
//   - the error text carries the option name but nothing of the DSN value;
//   - a DSN holding only harmless options is accepted (no false positive on them).
//
// The option list below is written out here on purpose, not read from localFileOptions:
// the oracle must not share the code under test's table. TestLocalFileOptionsCoverTheDrivers
// keeps the production table in step with the drivers.
type refusalCase struct {
	backend string
	name    string // lower-case option as reported
	style   string // "url", "kv", "mysql"
	value   string
}

var refusalCases = []refusalCase{
	{"mysql", "allowallfiles", "mysql", "true"},
	{"mongodb", "tlscafile", "url", "/etc/keyorix/config"},
	{"mongodb", "sslcertificateauthorityfile", "url", "/etc/keyorix/config"},
	{"mongodb", "tlscertificatekeyfile", "url", "/etc/keyorix/config"},
	{"mongodb", "sslclientcertificatekeyfile", "url", "/etc/keyorix/config"},
	{"mongodb", "tlscertificatefile", "url", "/etc/keyorix/config"},
	{"mongodb", "tlsprivatekeyfile", "url", "/etc/keyorix/config"},
	{"mongodb", "authmechanism=mongodb-oidc", "url", "MONGODB-OIDC"},
	{"mongodb", "authmechanism=mongodb-aws", "url", "MONGODB-AWS"},
	{"mongodb", "authmechanism=gssapi", "url", "GSSAPI"},
	{"postgres", "sslrootcert", "kv", "/etc/keyorix/config"},
	{"postgres", "sslcert", "kv", "/etc/keyorix/config"},
	{"postgres", "sslkey", "kv", "/etc/keyorix/config"},
	{"postgres", "passfile", "kv", "/etc/keyorix/config"},
	{"postgres", "servicefile", "kv", "/etc/keyorix/config"},
	{"postgres", "service", "kv", "/etc/keyorix/config"},
	{"postgres", "sslrootcert", "url", "/etc/keyorix/config"},
	{"postgres", "sslkey", "url", "/etc/keyorix/config"},
}

func refusalSpell(s string, mask uint32, enc bool, encMask uint32) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' && mask&(1<<(uint(i)%32)) != 0 {
			c -= 'a' - 'A'
		}
		if enc && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') && encMask&(1<<(uint(i)%32)) != 0 {
			const hexd = "0123456789ABCDEF"
			b.WriteByte('%')
			b.WriteByte(hexd[c>>4])
			b.WriteByte(hexd[c&15])
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func FuzzCheckLocalFileOptionsRefusesNamed(f *testing.F) {
	for i := range refusalCases {
		f.Add(uint8(i), uint32(0), uint8(0), uint32(0))
		f.Add(uint8(i), uint32(0xAAAAAAAA), uint8(3), uint32(0x55555555))
	}
	f.Add(uint8(10), uint32(1), uint8(2), uint32(0))  // postgres, \v separator
	f.Add(uint8(12), uint32(0), uint8(7), uint32(0))  // quoted key, spaces around '='
	f.Add(uint8(10), uint32(0), uint8(16), uint32(0)) // \v around '='
	f.Add(uint8(15), uint32(0), uint8(20), uint32(0)) // \v around '=' and before the key
	f.Fuzz(func(t *testing.T, sel uint8, caseMask uint32, sepSel uint8, encMask uint32) {
		c := refusalCases[int(sel)%len(refusalCases)]
		kvSeps := []string{" ", "\t", "\v", "\n", "\f", "\r"}
		urlSeps := []string{"?", "&"}
		const valueMarker = "VALUE-MARKER-9c1e"

		var dsn, want string
		want = c.name
		switch c.style {
		case "kv":
			key := refusalSpell(c.name, caseMask, false, 0)
			if sepSel&4 != 0 {
				key = "'" + key + "'"
			}
			eq := "="
			switch {
			case sepSel&16 != 0:
				eq = "\v=\v" // pgx trims \v around '=', RE2's \s does not match it
			case sepSel&8 != 0:
				eq = " = "
			}
			dsn = "host=db.example user=a" + kvSeps[int(sepSel)%len(kvSeps)] + key + eq + c.value + "-" + valueMarker
		case "mysql":
			key := refusalSpell(c.name, caseMask, false, 0)
			dsn = "u:p@tcp(db.example:3306)/db" + urlSeps[0] + "timeout=5s" + urlSeps[1] + key + "=" + c.value + valueMarker
		default: // url
			sep := urlSeps[int(sepSel)%len(urlSeps)]
			scheme := c.backend
			if scheme == "postgres" {
				scheme = "postgres"
			}
			if i := strings.IndexByte(c.name, '='); i >= 0 { // authmechanism=value
				k := refusalSpell(c.name[:i], caseMask, true, encMask)
				v := refusalSpell(c.value, caseMask>>3, false, 0)
				dsn = scheme + "://db.example/db" + sep + k + "=" + v
			} else {
				k := refusalSpell(c.name, caseMask, true, encMask)
				dsn = scheme + "://db.example/db" + sep + k + "=" + c.value + "-" + valueMarker
			}
		}

		err := CheckLocalFileOptions(c.backend, dsn)
		var fe *ForbiddenOptionError
		if !errors.As(err, &fe) {
			t.Fatalf("REFUSAL: %s DSN naming %q was accepted (err=%v)\n  dsn=%q", c.backend, want, err, dsn)
		}
		if !strings.EqualFold(fe.Option, want) {
			t.Fatalf("REFUSAL: refused option %q, want %q\n  dsn=%q", fe.Option, want, dsn)
		}
		if got := RefusedLocalFileOptions(c.backend, dsn); !slices.Contains(got, strings.ToLower(want)) {
			t.Fatalf("REFUSAL: RefusedLocalFileOptions = %q, want it to contain %q\n  dsn=%q", got, want, dsn)
		}
		if strings.Contains(err.Error(), valueMarker) || strings.Contains(err.Error(), "db.example") {
			t.Fatalf("REFUSAL: the refusal text quotes the DSN: %q", err.Error())
		}

		// Harmless options only: nothing to refuse.
		harmless := map[string]string{
			"postgres": "host=db.example user=a sslmode=require connect_timeout=5 application_name=x",
			"mysql":    "u:p@tcp(db.example:3306)/db?timeout=5s&readTimeout=2s&parseTime=true",
			"mongodb":  "mongodb://db.example/db?tls=true&retryWrites=true&appName=x",
		}[c.backend]
		if e := CheckLocalFileOptions(c.backend, harmless); e != nil {
			t.Fatalf("FALSE POSITIVE: harmless %s DSN refused: %v", c.backend, e)
		}
	})
}
