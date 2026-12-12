package dsn

import (
	"regexp"
	"strings"
)

// guardedConnectionOptions lists, per backend type, option values that switch the
// connection to a wire format netutil's egress guard cannot inspect, so the guard
// refuses the connection (NOV-3 P04: mysqlguard refuses the compressed protocol).
// Refusing them here tells the admin when the DSN is saved instead of at issue:
// CheckLocalFileOptions and RefusedLocalFileOptions report them like a local-file
// option.
// Key and the values the driver reads as on, lower case (go-sql-driver/mysql
// readBool also takes TRUE and True, which the lower-cased forms cover).
var guardedConnectionOptions = map[string]struct {
	key    string
	values []string
	reason string
}{
	"mysql": {key: "compress", values: []string{"1", "true"}, reason: "the egress guard refuses the compressed protocol, so no connection could be made"},
}

var guardedRE = map[string]*regexp.Regexp{}

func init() {
	for backend, rule := range guardedConnectionOptions {
		guardedRE[backend] = regexp.MustCompile(`(?:^|[^a-z0-9_])` + rule.key + space + `=` + space + `(` + strings.Join(rule.values, "|") + `)(?:$|[^a-z0-9_])`)
	}
}

// guardedConnectionOption returns the refusal for the first guardedConnectionOptions
// value in form (one of checkedForms), or nil.
func guardedConnectionOption(backendType, form string) *ForbiddenOptionError {
	re, ok := guardedRE[backendType]
	if !ok {
		return nil
	}
	m := re.FindStringSubmatch(form)
	if m == nil {
		return nil
	}
	rule := guardedConnectionOptions[backendType]
	return &ForbiddenOptionError{Backend: backendType, Option: rule.key + "=" + m[1], Reason: rule.reason}
}
