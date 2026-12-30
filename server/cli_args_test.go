package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRejectPositionalArgs(t *testing.T) {
	var none bytes.Buffer
	if code := rejectPositionalArgs(nil, &none); code != 0 || none.Len() != 0 {
		t.Fatalf("no positional arguments: got code %d, output %q; want 0 and nothing written", code, none.String())
	}

	var out bytes.Buffer
	if code := rejectPositionalArgs([]string{"version"}, &out); code != exitUsage {
		t.Fatalf("`version`: got code %d, want %d", code, exitUsage)
	}
	for _, want := range []string{`unknown command "version"`, "keyorix-server --version", "keyorix-server admin version", "Usage:", "-h"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q:\n%s", want, out.String())
		}
	}
}
