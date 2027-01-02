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
//	    --features airgap_updates --unbound --days 90 --key-id license-test --sign-key license-test.private.pem \
//	    --key-file deploy/trust/license.pub --out FILE
//
// license-issue refuses a licence whose not_after is later than the validity end on the signing
// key's own line (decision D1 (a), rule 1). The line is read from --key-file (default
// deploy/trust/license.pub) or --key-line, matched by --key-id; --key-valid-until can only confirm
// it. Proof and test tokens signed with an embedded test key that has no such line pass
// --no-key-end-check instead, which prints a WARNING.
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
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// issueNow is the issue time; tests replace it so they decide pass/fail without the calendar.
var issueNow = func() time.Time { return time.Now().UTC() }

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
	keyFile := fs.String("key-file", "", "trust file holding the signing key's line, matched by --key-id (default "+defaultKeyFile+")")
	keyLine := fs.String("key-line", "", "the signing key's line, `key-id=base64@YYYY-MM-DD`, instead of --key-file")
	keyValidUntil := fs.String("key-valid-until", "", "YYYY-MM-DD: confirm the validity end on the key line; a different date is refused, it never replaces the line")
	noKeyEnd := fs.Bool("no-key-end-check", false, "proof and test tokens only: do not check not_after against the signing key's validity end")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *licensee == "" || *keyID == "" || *signKey == "" || *out == "" || *days == 0 {
		return fmt.Errorf("--licensee, --days, --key-id, --sign-key and --out are required")
	}
	if *noKeyEnd && (*deployment != "" || *keyFile != "" || *keyLine != "" || *keyValidUntil != "") {
		return fmt.Errorf("--no-key-end-check is for proof and test tokens only and cannot be combined with --deployment-id, --key-file, --key-line or --key-valid-until")
	}
	if *keyFile != "" && *keyLine != "" {
		return fmt.Errorf("--key-file and --key-line are mutually exclusive")
	}
	now := issueNow()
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
	if *unbound {
		policy.Features = nil
	}
	if err := licenseverify.CheckIssuePolicy(policy); err != nil {
		if errors.Is(err, licenseverify.ErrUnboundFeatures) {
			return fmt.Errorf("%w (or pass --unbound for a proof or test token)", err)
		}
		return err
	}
	// The key's validity end comes from its own key line; without the waiver there is no way to
	// reach the signer without it (IssueChecked takes the key).
	var key trust.KeyInfo
	if !*noKeyEnd {
		var err error
		if key, err = issueKey(*keyFile, *keyLine, *keyID, *keyValidUntil); err != nil {
			return err
		}
		if err := licenseverify.CheckIssuePolicyForKey(policy, key, now); err != nil {
			return err
		}
	}
	if *unbound && len(lic.Features) > 0 {
		fmt.Fprintln(os.Stderr, "airgapkit: WARNING: --unbound: this licence is not bound to a deployment and grants its features on every install that trusts the key (proof and test use only)")
	}
	if *noKeyEnd {
		fmt.Fprintln(os.Stderr, "airgapkit: WARNING: --no-key-end-check: not_after is NOT checked against the signing key's validity end; binaries refuse this licence as soon as they refuse the key (proof and test use only)")
	}
	pemBytes, err := os.ReadFile(*signKey)
	if err != nil {
		return fmt.Errorf("read signing key: %w", err)
	}
	priv, err := licenseverify.ParsePrivateKeyPEM(pemBytes)
	if err != nil {
		return err
	}
	var tok string
	switch {
	case *noKeyEnd:
		tok, err = licenseverify.Issue(lic, priv)
	case *unbound:
		// The licence was checked against the key above; only the binding rule is waived.
		if err = licenseverify.CheckSigningKey(key, priv); err == nil {
			tok, err = licenseverify.Issue(lic, priv)
		}
	default:
		tok, err = licenseverify.IssueChecked(lic, key, priv, now)
	}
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
	if !*noKeyEnd {
		margin := licenseverify.KeyEndMargin(lic, key)
		fmt.Fprintf(os.Stderr, "airgapkit: key %s is valid to the end of %s UTC; not_after is %d days before binaries refuse it\n",
			key.KeyID, key.ValidUntil.Format("2006-01-02"), int(margin/(24*time.Hour)))
	}
	return nil
}

// defaultKeyFile is the trust file read when neither --key-file nor --key-line is given, relative
// to the working directory: run from the repository root, or name the file.
const defaultKeyFile = "deploy/trust/license.pub"

// issueKey reads the signing key's line from --key-line or the trust file and returns the key with
// its validity end. An absent or unreadable file is a refusal, never a skipped check.
func issueKey(keyFile, keyLine, keyID, confirm string) (trust.KeyInfo, error) {
	data := []byte(keyLine)
	if keyLine == "" {
		if keyFile == "" {
			keyFile = defaultKeyFile
		}
		var err error
		if data, err = os.ReadFile(keyFile); err != nil { // #nosec G304 -- trust file named by the operator's --key-file flag
			return trust.KeyInfo{}, fmt.Errorf("read key file %s: %w (name the file with --key-file or pass the line with --key-line; --no-key-end-check is for proof and test tokens only)", keyFile, err)
		}
	}
	return licenseverify.LookupIssueKey(data, keyID, confirm)
}
