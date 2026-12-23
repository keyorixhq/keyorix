package cmd

import (
	"strings"
	"testing"
)

// TestRun_EncodesErrorMessage: the final "Error:" line can quote foreign text (here a
// command argument holding an OSC 52 sequence and a bidi override). Run prints it with
// line breaks kept and every other control or bidi character removed.
func TestRun_EncodesErrorMessage(t *testing.T) {
	isolateCredentials(t)
	_, stderr := runCLIForTest(t, "dynamic-secret", "issue", "7\x1b]52;c;Zm9v\x07\u202e")
	if !strings.Contains(stderr, "invalid config id: 7]52;c;Zm9v") {
		t.Fatalf("unexpected stderr: %q", stderr)
	}
	if strings.ContainsAny(stderr, "\x1b\x07\r\u202e") {
		t.Fatalf("Run printed a control or bidi character: %q", stderr)
	}
}
