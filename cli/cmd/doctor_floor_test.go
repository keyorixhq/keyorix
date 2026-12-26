package cmd

import (
	"net/http/httptest"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/cliversion"
)

// TestDoctor_VersionFloorUsesSemVerPrecedence: a pre-release CLI sorts below its own final
// release, so a 1.2.0-rc.1 CLI does not satisfy a minimum_cli_version of 1.2.0 and doctor
// reports it, while the final and later builds pass.
func TestDoctor_VersionFloorUsesSemVerPrecedence(t *testing.T) {
	cases := []struct {
		name, cli, floor, want string
	}{
		{"pre-release below its final floor", "1.2.0-rc.1", "1.2.0", doctorFail},
		{"pre-release below a later pre-release floor", "1.2.0-rc.1", "1.2.0-rc.2", doctorFail},
		{"final meets a pre-release floor", "1.2.0", "1.2.0-rc.1", doctorPass},
		{"final meets its own floor", "1.2.0", "1.2.0", doctorPass},
		{"pre-release of a later version meets the floor", "1.3.0-rc.1", "1.2.0", doctorPass},
	}
	realVersion := cliversion.Version
	defer func() { cliversion.Version = realVersion }()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cliversion.Version = tc.cli
			d := healthyDoctorServer()
			d.versionBody = `{"api_version":1,"minimum_cli_version":"` + tc.floor + `"}`
			srv := httptest.NewServer(d.handler())
			defer srv.Close()
			useServer(t, srv.URL, "tok")
			c := runDoctorReport(t).check(t, "version")
			if c.Status != tc.want {
				t.Fatalf("cli %s floor %s: status %s, want %s: %s", tc.cli, tc.floor, c.Status, tc.want, c.Detail)
			}
			if tc.want != doctorPass && c.NextStep == "" {
				t.Errorf("a problem needs a next step: %+v", c)
			}
		})
	}
}
