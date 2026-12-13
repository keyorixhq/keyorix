package dsn

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// localFileOptions lists, per backend type, the admin_dsn options that make the
// database driver read a file from the Keyorix server's own disk, or let the
// remote database server make it read one.
//
// An admin_dsn is written by a project admin, not by the server operator, so
// these options hand a project admin the server's filesystem:
//
//   - mysql allowAllFiles=true: go-sql-driver/mysql then answers a LOCAL INFILE
//     request from the remote server with ANY local path. A rogue server on a
//     public address (it passes the host guard) asks for the config file on the
//     first statement and the driver sends it.
//
//   - mongodb tls*File / ssl*File: the driver reads the CA / client certificate /
//     key from the named path before it dials (existence and parse oracle, and
//     the server's own certificate chain goes to the target).
//
//   - postgres sslrootcert / sslcert / sslkey / passfile / servicefile / service:
//     pgx reads them in ParseConfig (same oracle class).
//
//   - mongodb authMechanism=MONGODB-OIDC / MONGODB-AWS / GSSAPI: the driver
//     authenticates with the server's OWN ambient credentials (the pod's
//     service-account token file, AZURE_FEDERATED_TOKEN_FILE /
//     AWS_WEB_IDENTITY_TOKEN_FILE, the Azure/GCP metadata endpoints, AWS
//     environment/instance credentials, a Kerberos cache) and presents them to
//     the target host, which in a hostile admin_dsn is the attacker's server.
//
// Keys are lower case; matching is case-insensitive. The list was taken from the
// drivers' own option parsers (mongo connstring, pgconn config.go, mysql dsn.go);
// TestLocalFileOptionsCoverTheDrivers keeps it in step with go.mod.
var localFileOptions = map[string][]string{
	"mysql": {"allowallfiles"},
	"mongodb": {
		"tlscafile", "sslcertificateauthorityfile",
		"tlscertificatekeyfile", "sslclientcertificatekeyfile",
		"tlscertificatefile", "tlsprivatekeyfile",
	},
	"postgres": {"sslrootcert", "sslcert", "sslkey", "passfile", "servicefile", "service"},
}

// ambientCredentialMechanisms lists, per backend type, option values that make
// the driver authenticate with the server's own credentials instead of the
// username and password in the DSN. Key and the forbidden values, lower case.
var ambientCredentialMechanisms = map[string]struct {
	key    string
	values []string
}{
	"mongodb": {key: "authmechanism", values: []string{"mongodb-oidc", "mongodb-aws", "gssapi"}},
}

// ForbiddenOptionError is returned when an admin_dsn names an option from
// localFileOptions. It names only the option the caller wrote, so it is safe to
// show to the API caller.
type ForbiddenOptionError struct {
	Backend string
	Option  string
	// Reason, when set, replaces the default "uses its own files or credentials"
	// explanation. It must not quote any part of the DSN.
	Reason string
}

func (e *ForbiddenOptionError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("admin_dsn option %q is not allowed for %s backends: %s", e.Option, e.Backend, e.Reason)
	}
	return fmt.Sprintf("admin_dsn option %q is not allowed for %s backends: it makes the server use its own files or credentials", e.Option, e.Backend)
}

var (
	localFileOptionRE = map[string]*regexp.Regexp{}
	ambientRE         = map[string]*regexp.Regexp{}
)

func init() {
	for backend, keys := range localFileOptions {
		// The key must follow a separator (start of string, or any byte that cannot
		// be part of a key) and be optionally closed by a quote and followed by '=',
		// which covers URL query strings, mysql parameters, mongodb options and
		// libpq key/value pairs. The separator is "not a key byte" rather than a
		// hand-picked list: pgx also splits on \v, which RE2's \s does not match.
		// Deliberately loose: a false positive is a rejected DSN, a false negative
		// is a file read.
		if rule, ok := ambientCredentialMechanisms[backend]; ok {
			ambientRE[backend] = regexp.MustCompile(`(?:^|[^a-z0-9_])` + rule.key + space + `=` + space + `(` + strings.Join(rule.values, "|") + `)`)
		}
		localFileOptionRE[backend] = regexp.MustCompile(`(?:^|[^a-z0-9_])(` + strings.Join(keys, "|") + `)['"]?` + space + `=`)
	}
}

// checkedForms is the DSN text the option rules are matched against, as written
// and with percent-escapes decoded (URL query keys are decoded by the drivers),
// lower case. For mysql the text is mysqlOptionsView(adminDSN): only the part of
// the DSN the driver reads as address and options.
func checkedForms(backendType, adminDSN string) []string {
	if backendType == "mysql" {
		adminDSN = mysqlOptionsView(adminDSN)
	}
	forms := []string{strings.ToLower(adminDSN)}
	if dec, err := url.QueryUnescape(adminDSN); err == nil {
		forms = append(forms, strings.ToLower(dec))
	}
	if dec, err := url.PathUnescape(adminDSN); err == nil {
		forms = append(forms, strings.ToLower(dec))
	}
	return forms
}

// mysqlOptionsView returns adminDSN reduced to what go-sql-driver/mysql reads as
// address and options, cut the way its ParseDSN cuts it: at the LAST '/', the
// text before the last '@' of what precedes it is the user and password, the text
// after the first '?' following it is the parameters, and what lies between is the
// database name. The user, password and database name are free text that may
// contain an option's spelling ("xcompress=truex") without it being one, so they
// are left out. A DSN with no '/' is one the driver refuses and is returned
// unchanged (matched as a whole, as before). For matching only, never connecting.
func mysqlOptionsView(adminDSN string) string {
	i := strings.LastIndexByte(adminDSN, '/')
	if i < 0 {
		return adminDSN
	}
	netAddr := adminDSN[strings.LastIndexByte(adminDSN[:i], '@')+1 : i]
	_, params, _ := strings.Cut(adminDSN[i+1:], "?")
	return netAddr + "/?" + params
}

// space is every byte pgx trims around a key or '=' (RE2's \s lacks \v).
const space = `[\t\n\v\f\r ]*`

// CheckLocalFileOptions returns a *ForbiddenOptionError when adminDSN names an
// option that makes the driver for backendType touch the local filesystem. Other
// backend types are not checked. The DSN is examined as written and again with
// percent-escapes decoded (URL query keys are decoded by the drivers).
func CheckLocalFileOptions(backendType, adminDSN string) error {
	re, ok := localFileOptionRE[backendType]
	if !ok {
		return nil
	}
	for _, f := range checkedForms(backendType, adminDSN) {
		if m := re.FindStringSubmatch(f); m != nil {
			return &ForbiddenOptionError{Backend: backendType, Option: m[1]}
		}
		if are, ok := ambientRE[backendType]; ok {
			if m := are.FindStringSubmatch(f); m != nil {
				return &ForbiddenOptionError{Backend: backendType, Option: ambientCredentialMechanisms[backendType].key + "=" + m[1]}
			}
		}
		// Also refuse guardedConnectionOptions (guarded_options.go).
		if fe := guardedConnectionOption(backendType, f); fe != nil {
			return fe
		}
	}
	return nil
}

// RefusedLocalFileOptions returns every option CheckLocalFileOptions refuses in
// adminDSN, as the lower-case names CheckLocalFileOptions reports them
// (authMechanism with its value: "authmechanism=mongodb-aws"), each once, in
// first-seen order. Every name comes from localFileOptions,
// ambientCredentialMechanisms or guardedConnectionOptions, never from the rest of
// the DSN. nil when CheckLocalFileOptions would accept the DSN.
func RefusedLocalFileOptions(backendType, adminDSN string) []string {
	re, ok := localFileOptionRE[backendType]
	if !ok {
		return nil
	}
	var out []string
	add := func(name string) {
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	for _, f := range checkedForms(backendType, adminDSN) {
		for _, m := range re.FindAllStringSubmatch(f, -1) {
			add(m[1])
		}
		if are, ok := ambientRE[backendType]; ok {
			for _, m := range are.FindAllStringSubmatch(f, -1) {
				add(ambientCredentialMechanisms[backendType].key + "=" + m[1])
			}
		}
		if fe := guardedConnectionOption(backendType, f); fe != nil {
			add(fe.Option)
		}
	}
	return out
}
