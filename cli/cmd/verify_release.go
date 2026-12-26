package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/cli/internal/cliout"
	"github.com/keyorixhq/keyorix/cli/internal/sigverify"
	"github.com/keyorixhq/keyorix/internal/releaseverify"
)

var (
	verifyReleaseTrustedRoot string
	verifyReleaseBundle      string
	verifyReleaseTag         string
	verifyReleaseIdentity    string
	verifyReleaseIssuer      string
	verifyReleaseRequireSig  bool
)

// releaseTagPattern is the shape of a keyorix release tag; --tag builds the required
// certificate identity from it, so nothing else is accepted.
var releaseTagPattern = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$`)

// verifyReleaseFiles checks the directory against the checksums.txt content it is given;
// a variable so a test can change checksums.txt on disk between the signature check and
// the file check (which must then make no difference: nothing reads it a second time).
var verifyReleaseFiles = releaseverify.VerifyManifest

var verifyReleaseCmd = &cobra.Command{
	Use:   "verify-release <dir> [--trusted-root file --tag vX.Y.Z]",
	Short: "Check a downloaded release directory against its checksums.txt and signature, offline",
	Long: `verify-release hashes every file in <dir> (SHA-256) and compares it, in constant time,
with the digest checksums.txt lists. It needs no network and no login.

It fails (exit 1, nothing is reported as verified) when a file's digest differs, a listed
file is missing, the directory holds a file checksums.txt does not list, a name in
checksums.txt is repeated, absolute or leaves the directory, or a file or checksums.txt is
a symlink. checksums.txt.sig, .pem, .sigstore.json and .bundle may sit in the directory
unlisted.

Without --trusted-root it does NOT check who produced checksums.txt, says
SIGNATURE NOT VERIFIED and that only checksums were verified, and exits 0. In a script or
pipeline that must not accept an unsigned release, add --require-signature: it exits 2
without --trusted-root (nothing is checked), and with it a missing or bad signature exits 1.

With --trusted-root <file> (a Sigstore trusted root copied from a connected host) it first
verifies the Sigstore bundle over checksums.txt, offline: --bundle, or else
checksums.txt.sigstore.json or checksums.txt.bundle in <dir>. The signing certificate must
chain to a Fulcio CA in the trusted root at the time Rekor logged the signature, be a
code-signing certificate, carry an SCT from a CT log in the trusted root, and name the
required identity and OIDC issuer exactly; the bundle must hold a Rekor entry of a log in
the trusted root, with a valid signed entry timestamp, inclusion proof and signed
checkpoint. The identity defaults to the keyorix release workflow for --tag
(.../.github/workflows/release.yml@refs/tags/<tag>) and the issuer to GitHub Actions;
--certificate-identity and --certificate-oidc-issuer override them. Any failure exits 1
with one line naming the reason, and SIGNATURE VERIFIED is printed only when the signature
and every file checked out. See docs/operator/verifying-releases.md.`,
	Example: `  keyorix verify-release ./keyorix-v1.2.3
  keyorix verify-release ./keyorix-v1.2.3 --trusted-root trusted_root.json --tag v1.2.3`,
	Args: cobra.ExactArgs(1),
	RunE: runVerifyRelease,
}

func init() {
	f := verifyReleaseCmd.Flags()
	f.StringVar(&verifyReleaseTrustedRoot, "trusted-root", "",
		"Sigstore trusted root JSON (copied from a connected host) to verify the checksums.txt signature bundle against, offline")
	f.StringVar(&verifyReleaseBundle, "bundle", "",
		"Sigstore bundle over checksums.txt (default: checksums.txt.sigstore.json, else checksums.txt.bundle, in <dir>); needs --trusted-root")
	f.StringVar(&verifyReleaseTag, "tag", "",
		"release tag the files claim to be (vX.Y.Z); the signer must be the keyorix release workflow for this tag; needs --trusted-root")
	f.StringVar(&verifyReleaseIdentity, "certificate-identity", "",
		"required signing identity (certificate SAN), matched exactly; overrides the one --tag implies; needs --trusted-root")
	f.StringVar(&verifyReleaseIssuer, "certificate-oidc-issuer", "",
		"required OIDC issuer of the signing certificate, matched exactly (default "+sigverify.GitHubActionsIssuer+"); needs --trusted-root")
	f.BoolVar(&verifyReleaseRequireSig, "require-signature", false,
		"exit non-zero unless the signature of checksums.txt was verified (refuses to run without --trusted-root); without it a checksums-only run exits 0 and says so")
}

func runVerifyRelease(cmd *cobra.Command, args []string) error {
	dir := args[0]
	out := cmd.OutOrStdout()

	var (
		sig  *sigverify.Result
		opts sigverify.Options
	)
	if verifyReleaseTrustedRoot == "" {
		if verifyReleaseRequireSig {
			return usageErrorf("--require-signature needs --trusted-root (and --tag): without a trusted root no signature is checked, so nothing was checked")
		}
		for _, fl := range []struct{ name, val string }{{"--bundle", verifyReleaseBundle}, {"--tag", verifyReleaseTag},
			{"--certificate-identity", verifyReleaseIdentity}, {"--certificate-oidc-issuer", verifyReleaseIssuer}} {
			if fl.val != "" {
				return usageErrorf("%s needs --trusted-root: without a trusted root the signature cannot be verified, so nothing was checked", fl.name)
			}
		}
	} else {
		var err error
		if opts, err = verifyReleaseSigOptions(dir); err != nil {
			return err
		}
	}

	// The one read of checksums.txt (#5536): the signature is verified over these bytes
	// and the files are compared with the list in these bytes, so a checksums.txt that
	// changes on disk afterwards cannot put an unsigned list between the two.
	manifest, err := releaseverify.ReadManifest(dir)
	if err != nil {
		return withExitCode(exitFailure, fmt.Errorf("NOT VERIFIED: %s", releaseverify.Quote(err.Error())))
	}

	if verifyReleaseTrustedRoot != "" {
		_, _ = fmt.Fprintf(out, "Verifying the signature of %s with %s against trusted root %s (offline) ...\n",
			releaseverify.ChecksumsFile, releaseverify.Quote(opts.BundlePath), releaseverify.Quote(opts.TrustedRootPath))
		sig, err = sigverify.VerifyArtifact(manifest, opts)
		if err != nil {
			if se, ok := errors.AsType[*sigverify.Error](err); ok {
				for _, l := range se.Detail {
					_, _ = fmt.Fprintf(out, "  %s\n", releaseverify.Quote(l))
				}
				return withExitCode(exitFailure, fmt.Errorf("NOT VERIFIED: signature (%s): %s. Do not install these files", se.Reason, releaseverify.Quote(se.Msg)))
			}
			return withExitCode(exitFailure, fmt.Errorf("NOT VERIFIED: signature: %s", releaseverify.Quote(err.Error())))
		}
		_, _ = fmt.Fprintf(out, "  signed by %s (issuer %s), logged in Rekor at %s (entry %d)\n",
			releaseverify.Quote(sig.Identity), releaseverify.Quote(sig.Issuer), sig.SignedAt.UTC().Format("2006-01-02T15:04:05Z"), sig.LogIndex)
	}

	// Names, details and OS errors come from the directory being checked, which is
	// exactly what this command distrusts: print them only through Quote so they
	// cannot carry terminal escapes that redraw or hide the verdict.
	_, _ = fmt.Fprintf(out, "Checking %s against %s ...\n", releaseverify.Quote(dir), releaseverify.ChecksumsFile)

	res, err := verifyReleaseFiles(manifest, dir)
	if res != nil {
		for _, f := range res.Files {
			if f.Status == releaseverify.StatusOK {
				_, _ = fmt.Fprintf(out, "  ok        %s\n", releaseverify.Quote(f.Name))
			} else {
				_, _ = fmt.Fprintf(out, "  %-9s %s: %s\n", cliout.SanitizeForTerminal(f.Status), releaseverify.Quote(f.Name), releaseverify.Quote(f.Detail))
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
	if sig == nil {
		_, _ = fmt.Fprintf(out, "SIGNATURE NOT VERIFIED: the signature of %s (no --trusted-root given). Only checksums were verified: the files are the ones checksums.txt lists; that proves nothing about who made checksums.txt. Add --require-signature to make this a failure.\n", releaseverify.ChecksumsFile)
		return nil
	}
	_, _ = fmt.Fprintf(out, "SIGNATURE VERIFIED: %s was signed by %s and recorded in the transparency log; the files are the ones it lists.\n",
		releaseverify.ChecksumsFile, releaseverify.Quote(sig.Identity))
	return nil
}

// verifyReleaseSigOptions resolves the signature inputs; any error it returns is a usage error.
func verifyReleaseSigOptions(dir string) (sigverify.Options, error) {
	opts := sigverify.Options{
		BundlePath:      verifyReleaseBundle,
		TrustedRootPath: verifyReleaseTrustedRoot,
		Identity:        verifyReleaseIdentity,
		Issuer:          verifyReleaseIssuer,
	}
	if verifyReleaseTag != "" && !releaseTagPattern.MatchString(verifyReleaseTag) {
		return opts, usageErrorf("--tag %s is not a release tag of the form vX.Y.Z, so nothing was checked", releaseverify.Quote(verifyReleaseTag))
	}
	if opts.Identity == "" {
		if verifyReleaseTag == "" {
			return opts, usageErrorf("--trusted-root needs --tag vX.Y.Z (the release you downloaded) or --certificate-identity: the signer identity is required, so nothing was checked")
		}
		opts.Identity = sigverify.ReleaseWorkflowIdentity(verifyReleaseTag)
	}
	if opts.Issuer == "" {
		opts.Issuer = sigverify.GitHubActionsIssuer
	}
	if opts.BundlePath == "" {
		// The first default that exists; if neither does, Verify refuses naming the first.
		opts.BundlePath = filepath.Join(dir, releaseverify.ChecksumsFile+".sigstore.json")
		if alt := filepath.Join(dir, releaseverify.ChecksumsFile+".bundle"); !exists(opts.BundlePath) && exists(alt) {
			opts.BundlePath = alt
		}
	}
	return opts, nil
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
