package cmd

import (
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// registryNameRE is the vocabulary of the pilot questionnaire item 8.1 ("does a secret ever
// have to go on argv?"). It is deliberately narrower than secretish in secretflags_test.go
// and is checked on the string flags of EVERY command, the root's persistent flags included
// (TestSecretFlagsAreAllClassified skips those).
var registryNameRE = regexp.MustCompile(`(?i)(password|passphrase|token|secret|value|code|dsn|key)`)

// registryAlternativeRE is what a safe alternative to a secret on argv looks like in a
// help text or a refusal: an environment variable, stdin, a file or a hidden prompt.
var registryAlternativeRE = regexp.MustCompile(`(?i)(KEYORIX_[A-Z_]+|stdin|--[a-z-]*file|from-file|prompt)`)

// reviewedNonSecretStringFlags are string flags whose name matches registryNameRE (or whose
// help says INSECURE) and that were reviewed as carrying no secret. Every entry needs a reason.
// A flag here is also accepted from notSecretFlags in secretflags.go.
//
// #nosec G101 -- flag names and one-line reasons, no credentials.
var reviewedNonSecretStringFlags = map[string]string{}

func registryFlagKey(c *cobra.Command, f *pflag.Flag) string {
	path := strings.TrimPrefix(c.CommandPath(), rootCmd.Name())
	return strings.TrimSpace(path + " --" + f.Name)
}

func isStringFlag(f *pflag.Flag) bool {
	switch f.Value.Type() {
	case "string", "stringArray", "stringSlice", "stringToString":
		return true
	}
	return false
}

// TestSecretFlagRegistry derives the list of secret-bearing flags from the cobra tree (the
// tree is the source of truth, not a hand-kept list) and requires every candidate to be in
// exactly one of three states:
//
//  1. refused: in refusedSecretFlags, hidden from --help, and the refusal names an
//     env/stdin/file/prompt alternative;
//  2. warned: the help text says "INSECURE on the command line" and names the same kind
//     of alternative;
//  3. reviewed: on the short, reasoned allow-list (reviewedNonSecretStringFlags or
//     notSecretFlags).
//
// A new --api-key, --token or --dsn therefore fails here until it is classified. It does
// not prove the refusal works (TestRefusedSecretFlagsAreRefused does) or that a
// reviewed flag is really not secret (that is a human decision recorded with its reason).
func TestSecretFlagRegistry(t *testing.T) {
	applySecretFlagPolicy()

	refused := map[string]secretFlag{}
	for _, sf := range refusedSecretFlags {
		refused[sf.Command+" --"+sf.Flag] = sf
	}

	for key, reason := range reviewedNonSecretStringFlags {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("reviewedNonSecretStringFlags[%q] has no reason", key)
		}
	}
	for key, reason := range notSecretFlags {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("notSecretFlags[%q] has no reason", key)
		}
	}

	seen := map[string]bool{}
	var candidates, stringFlags int
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, s := range c.Commands() {
			walk(s)
		}
		if c.Name() == "help" || c.Name() == "completion" {
			return
		}
		c.LocalFlags().VisitAll(func(f *pflag.Flag) {
			if !isStringFlag(f) {
				return
			}
			stringFlags++
			key := registryFlagKey(c, f)
			_, isRefused := refused[key]
			insecureText := strings.Contains(strings.ToLower(f.Usage), "insecure")
			if !isRefused && !registryNameRE.MatchString(f.Name) && !insecureText {
				return
			}
			candidates++
			seen[key] = true

			if sf, ok := refused[key]; ok {
				if !f.Hidden {
					t.Errorf("%s is refused but still advertised in --help", key)
				}
				if !registryAlternativeRE.MatchString(sf.Instead) {
					t.Errorf("%s is refused but its refusal names no env/stdin/file/prompt alternative: %q", key, sf.Instead)
				}
				return
			}
			if strings.Contains(f.Usage, "INSECURE on the command line") {
				if !registryAlternativeRE.MatchString(f.Usage) {
					t.Errorf("%s warns INSECURE but names no env/stdin/file/prompt alternative: %q", key, f.Usage)
				}
				return
			}
			if _, ok := reviewedNonSecretStringFlags[key]; ok {
				return
			}
			if _, ok := notSecretFlags[key]; ok {
				return
			}
			t.Errorf("%s looks secret-bearing (name matches %s or help says insecure) but is not refused, "+
				"does not carry the \"INSECURE on the command line\" help text with an alternative, and is not reviewed: "+
				"classify it in secretflags.go (refusedSecretFlags / notSecretFlags) or reviewedNonSecretStringFlags", key, registryNameRE)
		})
	}
	walk(rootCmd)

	if stringFlags < 100 || candidates < len(refusedSecretFlags) {
		t.Fatalf("walked %d string flags and %d candidates; the registry walk is vacuous", stringFlags, candidates)
	}

	var stale []string
	for key := range reviewedNonSecretStringFlags {
		if !seen[key] {
			stale = append(stale, key)
		}
	}
	for key := range refused {
		if !seen[key] {
			stale = append(stale, key)
		}
	}
	sort.Strings(stale)
	for _, key := range stale {
		t.Errorf("%s is on a secret-flag list but matches no string flag of the command tree: remove or fix the entry", key)
	}
}
