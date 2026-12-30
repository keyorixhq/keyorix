// Command airgapkit is the issuance side of the air-gap proof (docs/operations/airgap-proof.md).
//
// `keyorix bundle build` and `keyorix license issue` (ADR-064, ADR-065) were removed from the
// public CLI (docs/cli-migration.md) and no maintainer tool replaces them in this repository, so
// a connected-side operator who wants to prove the air-gapped half has nothing to run. This
// command wraps the same public library calls (pkg/bundleverify.BuildManifest/Sign/WriteBundle,
// pkg/licenseverify.Issue) with the flags the ADRs name. It signs with a private key you hold; it
// is a proof and test aid, not release tooling: a release key never belongs on the machine that
// runs it.
//
//	go run ./scripts/airgap-proof/airgapkit bundle-build --src DIR --version v0.97.1 \
//	    --key-id update-test --sign-key update-test.private.pem [--min-upgrade-from v0.97.0] --out FILE
//	go run ./scripts/airgap-proof/airgapkit license-issue --licensee NAME --plan PLAN \
//	    --features airgap_updates --unbound --days 90 --key-id license-test --sign-key license-test.private.pem --out FILE
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/pkg/bundleverify"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: airgapkit bundle-build|license-issue [flags] (see the file header)")
	}
	var err error
	switch os.Args[1] {
	case "bundle-build":
		err = bundleBuild(os.Args[2:])
	case "license-issue":
		err = licenseIssue(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q (want bundle-build or license-issue)", os.Args[1])
	}
	if err != nil {
		fail(err.Error())
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "airgapkit:", msg)
	os.Exit(1)
}

func bundleBuild(args []string) error {
	fs := flag.NewFlagSet("bundle-build", flag.ContinueOnError)
	src := fs.String("src", "", "directory whose files become the bundle components (required)")
	version := fs.String("version", "", "bundle version, vX.Y.Z (required)")
	keyID := fs.String("key-id", "", "key id the signature names; must match an embedded update key (required)")
	signKey := fs.String("sign-key", "", "PKCS#8 PEM private key from `keyorix trust keygen --purpose update` (required)")
	minFrom := fs.String("min-upgrade-from", "", "oldest installed version that may import this bundle")
	out := fs.String("out", "", "bundle file to write; must not exist (required)")
	variant := fs.String("server-variant", bundleverify.VariantStandard, "server build the bundle carries: standard or airgap")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *variant != bundleverify.VariantStandard && *variant != bundleverify.VariantAirgap {
		return fmt.Errorf("--server-variant must be %s or %s", bundleverify.VariantStandard, bundleverify.VariantAirgap)
	}
	if *src == "" || *version == "" || *keyID == "" || *signKey == "" || *out == "" {
		return fmt.Errorf("--src, --version, --key-id, --sign-key and --out are required")
	}
	pemBytes, err := os.ReadFile(*signKey)
	if err != nil {
		return fmt.Errorf("read signing key: %w", err)
	}
	priv, err := bundleverify.ParsePrivateKeyPEM(pemBytes)
	if err != nil {
		return err
	}
	m, err := bundleverify.BuildManifest(*src, *version, *keyID, *minFrom, time.Now())
	if err != nil {
		return err
	}
	m.ServerVariant = *variant
	sig, err := bundleverify.Sign(m, priv)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", *out, err)
	}
	if err := bundleverify.WriteBundle(f, *src, m, sig); err != nil {
		_ = f.Close()
		_ = os.Remove(*out)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "airgapkit: wrote %s: version %s, %s server, key %s, %d components\n", *out, m.Version, m.ServerVariant, m.KeyID, len(m.Components))
	return nil
}

func licenseIssue(args []string) error {
	fs := flag.NewFlagSet("license-issue", flag.ContinueOnError)
	licensee := fs.String("licensee", "", "licensee name (required)")
	plan := fs.String("plan", "", "plan name")
	features := fs.String("features", "", "comma-separated feature keys, e.g. airgap_updates")
	days := fs.Int("days", 0, "validity in days from now; negative issues an already-expired license (required, non-zero)")
	deployment := fs.String("deployment-id", "", "bind the license to one deployment id (required when --features is set, unless --unbound)")
	unbound := fs.Bool("unbound", false, "proof and test tokens only: issue a feature licence without --deployment-id; it grants on every install that trusts the key")
	keyID := fs.String("key-id", "", "key id the token names; must match an embedded license key (required)")
	signKey := fs.String("sign-key", "", "PKCS#8 PEM private key from `keyorix trust keygen --purpose license` (required)")
	out := fs.String("out", "", "token file to write, mode 0600; must not exist (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *licensee == "" || *keyID == "" || *signKey == "" || *out == "" || *days == 0 {
		return fmt.Errorf("--licensee, --days, --key-id, --sign-key and --out are required")
	}
	now := time.Now().UTC()
	lic := licenseverify.License{
		Licensee:     *licensee,
		Plan:         *plan,
		IssuedAt:     now,
		NotAfter:     now.Add(time.Duration(*days) * 24 * time.Hour),
		DeploymentID: *deployment,
		KeyID:        *keyID,
	}
	for f := range strings.SplitSeq(*features, ",") {
		if f = strings.TrimSpace(f); f != "" {
			lic.Features = append(lic.Features, f)
		}
	}
	// An already-expired token (--days < 0) is issued a year before it lapsed: issued_at after
	// not_after fails the issuing policy, and Evaluate's clock check would call it invalid
	// instead of expired.
	if lic.NotAfter.Before(lic.IssuedAt) {
		lic.IssuedAt = lic.NotAfter.Add(-365 * 24 * time.Hour)
	}
	// The issuing policy runs before the signing key is read: a refused licence never
	// touches the key. --unbound waives only the binding rule, loudly.
	if *unbound && *deployment != "" {
		return fmt.Errorf("--unbound and --deployment-id are mutually exclusive")
	}
	policy := lic
	issue := licenseverify.IssueChecked
	if *unbound {
		policy.Features = nil
		issue = licenseverify.Issue
	}
	if err := licenseverify.CheckIssuePolicy(policy); err != nil {
		if errors.Is(err, licenseverify.ErrUnboundFeatures) {
			return fmt.Errorf("%w (or pass --unbound for a proof or test token)", err)
		}
		return err
	}
	if *unbound && len(lic.Features) > 0 {
		fmt.Fprintln(os.Stderr, "airgapkit: WARNING: --unbound: this licence is not bound to a deployment and grants its features on every install that trusts the key (proof and test use only)")
	}
	pemBytes, err := os.ReadFile(*signKey)
	if err != nil {
		return fmt.Errorf("read signing key: %w", err)
	}
	priv, err := licenseverify.ParsePrivateKeyPEM(pemBytes)
	if err != nil {
		return err
	}
	tok, err := issue(lic, priv)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", *out, err)
	}
	if _, err := f.WriteString(tok + "\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(*out)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "airgapkit: wrote %s: licensee %q, features %v, not_after %s\n", *out, lic.Licensee, lic.Features, lic.NotAfter.Format(time.RFC3339))
	return nil
}
