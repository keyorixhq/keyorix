package crypto

// Red-proof tail for the FuzzPassphraseSources oracle (ppCheck): the cases added
// by FUZZ-ORACLE-TAILS-DEC-1 (#5012). They live in their own file so that
// scripts/redproof.sh can run them against the pre-fix ppCheck.

import (
	"errors"
	"testing"
)

func TestPassphraseOracle_RedProofTails(t *testing.T) {
	const withFile = 0x10 // <env>_FILE set next to the other source
	content := []byte("pre" + ppSentinel + "post\n")
	envContent := []byte("  pre" + ppSentinel + "post \t\n")
	want := []byte("pre" + ppSentinel + "post")

	// Controls: a correct resolution is not reported, so a red below is the fault.
	for name, err := range map[string]error{
		"fd wins over _FILE":                      ppCheck(want, nil, "d", 1|withFile, content, 0o600),
		"file wins over _FILE":                    ppCheck(want, nil, "d", 2|withFile, content, 0o600),
		"stdin wins over _FILE":                   ppCheck(want, nil, "d", 4|withFile, content, 0o600),
		"environment value, whitespace-trimmed":   ppCheck(want, nil, "d", 8, envContent, 0),
		"_FILE alone refused (no other source)":   ppCheck(nil, errors.New("e"), "d", withFile, content, 0o600),
		"_FILE alone accepted (secretenv's call)": ppCheck(want, nil, "d", withFile, content, 0o600),
	} {
		if err != nil {
			t.Errorf("oracle rejects a correct resolution (%s): %v", name, err)
		}
	}

	refused := errors.New("refused")
	for name, err := range map[string]error{
		// A valid fd, file or stdin source refused because <env>_FILE was read first:
		// the oracle used to forgive every refusal when _FILE was also set.
		"valid fd refused with _FILE set":    ppCheck(nil, refused, "d", 1|withFile, content, 0),
		"valid file refused with _FILE set":  ppCheck(nil, refused, "d", 2|withFile, content, 0o600),
		"valid stdin refused with _FILE set": ppCheck(nil, refused, "d", 4|withFile, content, 0),
		// _FILE read ahead of the flags: the decoy bytes come back.
		"_FILE read ahead of fd":    ppCheck(append(append([]byte{}, want...), "-decoy"...), nil, "d", 1|withFile, content, 0),
		"_FILE read ahead of file":  ppCheck(append(append([]byte{}, want...), "-decoy"...), nil, "d", 2|withFile, content, 0o600),
		"_FILE read ahead of stdin": ppCheck(append(append([]byte{}, want...), "-decoy"...), nil, "d", 4|withFile, content, 0),
		// The environment-variable rule: whitespace-trimmed (a file source is not),
		// and a blank value is refused.
		"environment value only newline-trimmed": ppCheck([]byte("  pre"+ppSentinel+"post \t"), nil, "d", 8, envContent, 0),
		"environment value untrimmed":            ppCheck(envContent, nil, "d", 8, envContent, 0),
		"blank environment value accepted":       ppCheck(nil, nil, "d", 8, []byte(" \t\n"), 0),
		"valid environment value refused":        ppCheck(nil, refused, "d", 8, envContent, 0),
	} {
		if err == nil {
			t.Errorf("oracle missed planted fault: %s", name)
		}
	}
}
