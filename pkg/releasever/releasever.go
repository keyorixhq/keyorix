// Package releasever parses Keyorix release versions and orders them by SemVer 2.0.0
// precedence (https://semver.org/spec/v2.0.0.html, section 11). It is the one place that
// decides whether one release is newer than another, so an update path never orders a
// pre-release above the final release of the same number. Standard library only: the
// thin CLI and the offline verifiers import it.
package releasever

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// maxLen bounds the accepted input; real release versions are far shorter.
const maxLen = 256

// ErrInvalid is returned for any string that is not a [v]MAJOR.MINOR.PATCH[-PRE][+BUILD]
// version.
var ErrInvalid = errors.New("not a vMAJOR.MINOR.PATCH[-PRERELEASE][+BUILD] version")

// Version is a parsed release version. Build metadata is validated but not kept: it has
// no effect on precedence.
type Version struct {
	Major, Minor, Patch uint64
	// Pre holds the dot-separated pre-release identifiers; empty for a final release.
	Pre []string
}

// IsPrerelease reports whether v carries a pre-release part (e.g. "-rc.1").
func (v Version) IsPrerelease() bool { return len(v.Pre) > 0 }

// String renders v without a "v" prefix and without build metadata.
func (v Version) String() string {
	s := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.IsPrerelease() {
		s += "-" + strings.Join(v.Pre, ".")
	}
	return s
}

// Parse accepts "MAJOR.MINOR.PATCH" with an optional leading "v", an optional
// "-PRERELEASE" and an optional "+BUILD", as defined by SemVer 2.0.0. Surrounding
// whitespace is ignored. Leading zeros in numeric fields, empty identifiers and
// characters outside [0-9A-Za-z-] are rejected.
func Parse(s string) (Version, error) {
	s = strings.TrimSpace(s)
	if len(s) > maxLen {
		return Version{}, fmt.Errorf("%w: longer than %d bytes", ErrInvalid, maxLen)
	}
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		if err := checkIdentifiers(s[i+1:], false); err != nil {
			return Version{}, fmt.Errorf("%w: build metadata: %v", ErrInvalid, err)
		}
		s = s[:i]
	}
	var v Version
	if i := strings.IndexByte(s, '-'); i >= 0 {
		pre := s[i+1:]
		if err := checkIdentifiers(pre, true); err != nil {
			return Version{}, fmt.Errorf("%w: pre-release: %v", ErrInvalid, err)
		}
		v.Pre = strings.Split(pre, ".")
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Version{}, ErrInvalid
	}
	nums := [3]*uint64{&v.Major, &v.Minor, &v.Patch}
	for i, p := range parts {
		if !isNumeric(p) || (len(p) > 1 && p[0] == '0') {
			return Version{}, fmt.Errorf("%w: invalid component %q", ErrInvalid, p)
		}
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return Version{}, fmt.Errorf("%w: invalid component %q", ErrInvalid, p)
		}
		*nums[i] = n
	}
	return v, nil
}

// Compare returns -1, 0 or 1 when a has lower, equal or higher precedence than b.
func Compare(a, b Version) int {
	for _, d := range [3][2]uint64{{a.Major, b.Major}, {a.Minor, b.Minor}, {a.Patch, b.Patch}} {
		if d[0] != d[1] {
			if d[0] < d[1] {
				return -1
			}
			return 1
		}
	}
	// A final release has higher precedence than any pre-release of the same number.
	switch {
	case !a.IsPrerelease() && !b.IsPrerelease():
		return 0
	case !a.IsPrerelease():
		return 1
	case !b.IsPrerelease():
		return -1
	}
	for i := 0; i < len(a.Pre) && i < len(b.Pre); i++ {
		if c := compareIdentifier(a.Pre[i], b.Pre[i]); c != 0 {
			return c
		}
	}
	// All shared identifiers equal: the shorter set has lower precedence.
	switch {
	case len(a.Pre) < len(b.Pre):
		return -1
	case len(a.Pre) > len(b.Pre):
		return 1
	}
	return 0
}

// CompareStrings parses a and b and compares them; an unparsable input is an error,
// never an ordering.
func CompareStrings(a, b string) (int, error) {
	va, err := Parse(a)
	if err != nil {
		return 0, fmt.Errorf("version %q: %w", a, err)
	}
	vb, err := Parse(b)
	if err != nil {
		return 0, fmt.Errorf("version %q: %w", b, err)
	}
	return Compare(va, vb), nil
}

// compareIdentifier orders two pre-release identifiers: numeric ones numerically (by
// length first, so arbitrarily long digit strings never overflow), numeric below
// alphanumeric, alphanumeric ones in ASCII order.
func compareIdentifier(a, b string) int {
	an, bn := isNumeric(a), isNumeric(b)
	switch {
	case an && bn:
		if len(a) != len(b) {
			if len(a) < len(b) {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	case an:
		return -1
	case bn:
		return 1
	}
	return strings.Compare(a, b)
}

// checkIdentifiers validates a dot-separated identifier list. For pre-release
// identifiers, numeric ones must not have leading zeros.
func checkIdentifiers(s string, prerelease bool) error {
	for id := range strings.SplitSeq(s, ".") {
		if id == "" {
			return errors.New("empty identifier")
		}
		for i := 0; i < len(id); i++ {
			c := id[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-') {
				return fmt.Errorf("invalid character in identifier %q", id)
			}
		}
		if prerelease && isNumeric(id) && len(id) > 1 && id[0] == '0' {
			return fmt.Errorf("numeric identifier %q has a leading zero", id)
		}
	}
	return nil
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
