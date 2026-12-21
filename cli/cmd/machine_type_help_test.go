package cmd

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/machinetypes"
)

// TestMachineTypeHelp_ListsEveryValidType: `--type` help on `machine create` and
// `machine migrate-from-user` names exactly the set the server validates against
// (pkg/machinetypes, which internal/core builds validMachineTypes from), so a type added to
// the set shows up in the help and the help cannot omit one the server accepts (#5822).
func TestMachineTypeHelp_ListsEveryValidType(t *testing.T) {
	// Premise: the two types #5822 found missing are in the source set.
	for _, want := range []string{"node", "agent"} {
		if !slices.Contains(machinetypes.All, want) {
			t.Fatalf("premise: %q missing from machinetypes.All %v", want, machinetypes.All)
		}
	}

	for _, c := range []*cobra.Command{machineCreateCmd, machineMigrateFromUserCmd} {
		t.Run(c.Name(), func(t *testing.T) {
			f := c.Flags().Lookup("type")
			if f == nil {
				t.Fatal("no --type flag")
			}
			list, ok := strings.CutPrefix(f.Usage, "Identity type: ")
			if !ok {
				t.Fatalf("usage %q does not start with %q", f.Usage, "Identity type: ")
			}
			if got := strings.Split(list, " | "); !slices.Equal(got, machinetypes.All) {
				t.Errorf("help lists %v, source set is %v (order and members must match)", got, machinetypes.All)
			}

			// And what a user reads from --help, not just the flag struct.
			help := c.UsageString()
			for _, typ := range machinetypes.All {
				if !strings.Contains(help, typ) {
					t.Errorf("--help output does not mention type %q", typ)
				}
			}
		})
	}
}

// TestLicenseGraceHoursHelp_NamesTheCap: both `license install` and `license status` say
// how large --grace-hours may be, using licenseverify.MaxGraceHours (LICENSE-CLOCK-1, #5756).
func TestLicenseGraceHoursHelp_NamesTheCap(t *testing.T) {
	capHours := strconv.Itoa(licenseverify.MaxGraceHours)
	for _, c := range []*cobra.Command{licenseInstallCmd, licenseStatusCmd} {
		t.Run(c.Name(), func(t *testing.T) {
			f := c.Flags().Lookup("grace-hours")
			if f == nil {
				t.Fatal("no --grace-hours flag")
			}
			if !strings.Contains(f.Usage, capHours) {
				t.Errorf("usage %q does not state the cap %s", f.Usage, capHours)
			}
			if !strings.Contains(f.Usage, "336") {
				t.Errorf("usage %q lost the default (336)", f.Usage)
			}
			if !strings.Contains(c.UsageString(), capHours) {
				t.Errorf("--help output does not state the cap %s", capHours)
			}
		})
	}
	// The number in the help is the number of days it claims.
	if licenseverify.MaxGraceHours != 90*24 || !strings.Contains(graceHoursUsage, "= 90d") {
		t.Errorf("MaxGraceHours = %d, usage %q: the \"= 90d\" claim no longer matches", licenseverify.MaxGraceHours, graceHoursUsage)
	}
}
