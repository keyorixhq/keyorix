package cliversion

import (
	"runtime/debug"
	"testing"
)

func TestCommitFromSettings(t *testing.T) {
	const full = "0123456789abcdef0123456789abcdef01234567"
	cases := []struct {
		name string
		in   []debug.BuildSetting
		want string
	}{
		{"no vcs info", nil, "none"},
		{"clean tree", []debug.BuildSetting{{Key: "vcs.revision", Value: full}, {Key: "vcs.modified", Value: "false"}}, "012345678"},
		{"dirty tree", []debug.BuildSetting{{Key: "vcs.revision", Value: full}, {Key: "vcs.modified", Value: "true"}}, "012345678-dirty"},
		{"short revision kept", []debug.BuildSetting{{Key: "vcs.revision", Value: "abc1234"}}, "abc1234"},
		{"modified without revision", []debug.BuildSetting{{Key: "vcs.modified", Value: "true"}}, "none"},
	}
	for _, c := range cases {
		if got := commitFromSettings(c.in); got != c.want {
			t.Errorf("%s: commitFromSettings = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestCommit_LdflagsValueWins(t *testing.T) {
	old := commit
	t.Cleanup(func() { commit = old })
	commit = "deadbee"
	if got := Commit(); got != "deadbee" {
		t.Fatalf("Commit() = %q, want the injected value", got)
	}
}
