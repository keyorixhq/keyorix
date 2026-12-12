package skew

import "testing"

// TestCheckPrereleaseFloor pins SemVer 2.0.0 precedence for the minimum_cli_version floor:
// a pre-release sorts below the final release of the same number, so an rc CLI must not
// pass a final floor and a final CLI must not be refused by an rc floor.
func TestCheckPrereleaseFloor(t *testing.T) {
	tests := []struct {
		name         string
		cliVersion   string
		serverMinCLI string
		wantRefuse   bool
	}{
		{"rc CLI vs final floor of the same number: refuse", "0.98.0-rc.1", "0.98.0", true},
		{"rc CLI with v prefix vs final floor: refuse", "v0.98.0-rc.1", "0.98.0", true},
		{"final CLI vs rc floor of the same number: ok", "0.98.0", "0.98.0-rc.1", false},
		{"rc CLI vs older final floor: ok", "0.98.0-rc.1", "0.97.9", false},
		{"rc.2 CLI vs rc.1 floor: ok", "0.98.0-rc.2", "0.98.0-rc.1", false},
		{"rc.1 CLI vs rc.2 floor: refuse", "0.98.0-rc.1", "0.98.0-rc.2", true},
		{"rc.2 CLI vs rc.10 floor: numeric identifiers compare numerically, refuse", "0.98.0-rc.2", "0.98.0-rc.10", true},
		{"alpha CLI vs rc floor: refuse", "0.98.0-alpha.1", "0.98.0-rc.1", true},
		{"equal final versions: ok", "0.98.0", "0.98.0", false},
		{"equal rc versions: ok", "0.98.0-rc.1", "0.98.0-rc.1", false},
		{"build metadata does not affect precedence: ok", "0.98.0+build.5", "0.98.0", false},
		{"rc CLI on a different major line than the floor: refuse", "0.98.0-rc.1", "1.0.0", true},
		{"garbage CLI version fails open", "0.98.0-", "0.98.0", false},
		{"garbage floor fails open", "0.98.0-rc.1", "not-a-version", false},
		{"leading-zero floor is not a SemVer version and fails open", "0.0.0", "00.0.1", false},
		{"dev CLI vs rc floor fails open", "dev", "0.98.0-rc.1", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Check(tt.cliVersion, 1, 1, tt.serverMinCLI)
			if got.Refuse != tt.wantRefuse {
				t.Fatalf("Check(%q, floor %q).Refuse = %v, want %v (result: %+v)", tt.cliVersion, tt.serverMinCLI, got.Refuse, tt.wantRefuse, got)
			}
			if tt.wantRefuse && got.Reason == "" {
				t.Fatalf("Refuse=true but Reason is empty")
			}
			if got.Warning != "" {
				t.Fatalf("unexpected warning with matching epochs: %q", got.Warning)
			}
		})
	}
}
