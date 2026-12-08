package cmd

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/internal/releaseverify"
)

var verifyReleaseTrustedRoot string

var verifyReleaseCmd = &cobra.Command{
	Use:   "verify-release <dir> [--trusted-root file]",
	Short: "Check a downloaded release directory against its checksums.txt, offline",
	Long: `verify-release hashes every file in <dir> (SHA-256) and compares it, in constant time,
with the digest checksums.txt lists. It needs no network and no login.

It fails (exit 1, nothing is reported as verified) when a file's digest differs, a listed
file is missing, the directory holds a file checksums.txt does not list, a name in
checksums.txt is repeated, absolute or leaves the directory, or a file or checksums.txt is
a symlink. checksums.txt.sig, .pem, .sigstore.json and .bundle may sit in the directory
unlisted.

What it does NOT check: who produced checksums.txt. This build has no Sigstore verifier, so
the signature of checksums.txt is not verified and the output says so; --trusted-root is
refused rather than ignored. Verify the signature separately (docs/operator/verifying-releases.md).`,
	Example: `  keyorix verify-release ./keyorix-v1.2.3`,
	Args:    cobra.ExactArgs(1),
	RunE:    runVerifyRelease,
}

func init() {
	verifyReleaseCmd.Flags().StringVar(&verifyReleaseTrustedRoot, "trusted-root", "",
		"Sigstore trusted root JSON to verify the checksums.txt signature bundle with (not available in this build: the command refuses it instead of skipping the check)")
}

func runVerifyRelease(cmd *cobra.Command, args []string) error {
	if verifyReleaseTrustedRoot != "" {
		return withExitCode(exitFailure, errors.New("--trusted-root: this build of keyorix cannot verify the checksums.txt signature (no Sigstore verification library is built in), so nothing was checked. "+
			"Run without --trusted-root to check the files against checksums.txt only, and verify the signature with cosign (docs/operator/verifying-releases.md)"))
	}
	dir := args[0]
	out := cmd.OutOrStdout()
	// Names, details and OS errors come from the directory being checked, which is
	// exactly what this command distrusts: print them only through Quote so they
	// cannot carry terminal escapes that redraw or hide the verdict.
	_, _ = fmt.Fprintf(out, "Checking %s against %s ...\n", releaseverify.Quote(dir), releaseverify.ChecksumsFile)

	res, err := releaseverify.Verify(dir)
	if res != nil {
		for _, f := range res.Files {
			if f.Status == releaseverify.StatusOK {
				_, _ = fmt.Fprintf(out, "  ok        %s\n", releaseverify.Quote(f.Name))
			} else {
				_, _ = fmt.Fprintf(out, "  %-9s %s: %s\n", f.Status, releaseverify.Quote(f.Name), releaseverify.Quote(f.Detail))
			}
		}
	}
	if err != nil {
		if ve, ok := errors.AsType[*releaseverify.VerifyError](err); ok {
			return withExitCode(exitFailure, fmt.Errorf("NOT VERIFIED: %s (%s). Do not install these files; download the release again", ve.Summary(), releaseverify.Quote(dir)))
		}
		return withExitCode(exitFailure, fmt.Errorf("NOT VERIFIED: %s", releaseverify.Quote(err.Error())))
	}
	_, _ = fmt.Fprintf(out, "CHECKSUMS OK: %d files match %s.\n", len(res.Files), releaseverify.ChecksumsFile)
	_, _ = fmt.Fprintf(out, "SIGNATURE NOT VERIFIED: the signature of %s (this build has no Sigstore verifier). The files are the ones checksums.txt lists; that proves nothing about who made checksums.txt.\n", releaseverify.ChecksumsFile)
	return nil
}
