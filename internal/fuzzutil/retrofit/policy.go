package retrofit

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Exchange is one recorded HTTP answer, reduced to what the access-policy oracles compare.
type Exchange struct {
	Status     int
	Body       []byte
	HeaderKeys []string // response header names, any order
	Dur        time.Duration
}

var (
	numRE = regexp.MustCompile(`[0-9]+`)
	// header names that legitimately differ per request
	volatileHeaders = map[string]bool{"Date": true, "Content-Length": true, "X-Request-Id": true, "X-Request-ID": true, "Traceparent": true}
)

// Shape reduces a response body to its structure: sorted JSON key paths, with short
// string leaves under "error", "message" and "code" kept (digits masked), so two answers
// that differ only in ids, timestamps or counts compare equal while a different message
// or an extra field does not. A non-JSON body compares by its digit-masked text.
func Shape(body []byte) string {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return "text:" + numRE.ReplaceAllString(strings.TrimSpace(string(body)), "N")
	}
	var out []string
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, c := range t {
				walk(prefix+"."+k, c)
			}
			if len(t) == 0 {
				out = append(out, prefix+"={}")
			}
		case []any:
			out = append(out, prefix+"=[]")
			for _, c := range t {
				walk(prefix+"[]", c)
			}
		case string:
			last := prefix[strings.LastIndex(prefix, ".")+1:]
			if (last == "error" || last == "message" || last == "code") && len(t) <= 120 {
				out = append(out, prefix+"="+numRE.ReplaceAllString(t, "N"))
			} else {
				out = append(out, prefix+":string")
			}
		default:
			out = append(out, fmt.Sprintf("%s:%T", prefix, t))
		}
	}
	walk("", v)
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func headerSet(keys []string) string {
	var ks []string
	for _, k := range keys {
		if !volatileHeaders[k] {
			ks = append(ks, k)
		}
	}
	sort.Strings(ks)
	return strings.Join(ks, ",")
}

// SwapVerdict judges a call that succeeded for a privileged principal and was repeated,
// setup kept, as a lower-privileged principal or a principal of another tenant: the
// repeat must be a denial (401 or 403).
func SwapVerdict(swapped Exchange) (bool, string) {
	if swapped.Status == 401 || swapped.Status == 403 {
		return true, ""
	}
	return false, fmt.Sprintf("repeat as a lower or foreign principal answered %d, want a denial (401/403)", swapped.Status)
}

// LeakVerdict compares the answer for an object the caller may not see with the answer for
// an object that does not exist, for one caller: status, body shape and response header
// names must be equal. Timing is judged separately (TimingClass) because it is noisy.
func LeakVerdict(hidden, absent Exchange) (bool, string) {
	var why []string
	if hidden.Status != absent.Status {
		why = append(why, fmt.Sprintf("status %d vs %d", hidden.Status, absent.Status))
	}
	if a, b := Shape(hidden.Body), Shape(absent.Body); a != b {
		why = append(why, "body shape differs")
	}
	if a, b := headerSet(hidden.HeaderKeys), headerSet(absent.HeaderKeys); a != b {
		why = append(why, "header names differ")
	}
	if len(why) == 0 {
		return true, ""
	}
	return false, strings.Join(why, "; ")
}

// TimingClass reports whether two sets of durations are in the same coarse class: the
// medians are within factor of each other, or both are under floor. Coarse by design.
func TimingClass(a, b []time.Duration, factor float64, floor time.Duration) bool {
	ma, mb := median(a), median(b)
	if ma < floor && mb < floor {
		return true
	}
	lo, hi := ma, mb
	if lo > hi {
		lo, hi = hi, lo
	}
	if lo <= 0 {
		return false
	}
	return float64(hi)/float64(lo) <= factor
}

func median(d []time.Duration) time.Duration {
	if len(d) == 0 {
		return 0
	}
	c := append([]time.Duration(nil), d...)
	slices.Sort(c)
	return c[len(c)/2]
}
