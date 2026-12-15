// Package sigverify checks a Sigstore bundle over a release's checksums.txt offline, using
// only the Go standard library: the ECDSA P-256 signature, the Fulcio certificate chain to
// a trusted root the operator supplies (evaluated at the Rekor integrated time, code-signing
// EKU), the signing identity and OIDC issuer (matched exactly), the embedded SCT, and the
// Rekor entry (signed entry timestamp, RFC 6962 inclusion proof, signed checkpoint). It
// never opens a network connection.
//
// Every check is required: a bundle that lacks an element a check needs is refused, never
// accepted with the check skipped. sigstore-go is used only by the tests in the separate
// crosscheck module, which compare its verdicts with this package's; it is not linked into
// the CLI.
package sigverify

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/keyorixhq/keyorix/cli/internal/regularfile"
)

// GitHubActionsIssuer is the OIDC issuer of GitHub Actions workflow tokens.
const GitHubActionsIssuer = "https://token.actions.githubusercontent.com"

// ReleaseWorkflowIdentity is the certificate identity (SAN) of the keyorix release
// workflow for tag, exactly as docs/operator/verifying-releases.md passes it to cosign.
func ReleaseWorkflowIdentity(tag string) string {
	return "https://github.com/keyorixhq/keyorix/.github/workflows/release.yml@refs/tags/" + tag
}

// Size caps for the three inputs. A real bundle is a few KiB, the public-good trusted
// root under 20 KiB and checksums.txt about 3 KiB.
const (
	maxBundleSize      = 1 << 20
	maxTrustedRootSize = 4 << 20
	maxArtifactSize    = 16 << 20
)

// Reason classifies a refusal.
type Reason string

const (
	ReasonInput            Reason = "input"                // flags or the signed file itself
	ReasonBundleMissing    Reason = "bundle-missing"       // no bundle file
	ReasonBundleInvalid    Reason = "bundle-invalid"       // unreadable, malformed or an unsupported kind of bundle
	ReasonRootInvalid      Reason = "trusted-root-invalid" // trusted root unreadable or malformed
	ReasonRootStale        Reason = "trusted-root-stale"   // root lacks the CA or log the bundle needs
	ReasonNoTlogEntry      Reason = "no-tlog-entry"        // bundle carries no transparency-log entry
	ReasonIdentity         Reason = "wrong-identity"       // certificate SAN is not the required identity
	ReasonIssuer           Reason = "wrong-issuer"         // certificate OIDC issuer is not the required one
	ReasonChain            Reason = "certificate-chain"    // certificate does not chain to a trusted Fulcio CA
	ReasonCertTime         Reason = "certificate-time"     // certificate not valid at the logged signing time
	ReasonEKU              Reason = "wrong-eku"            // certificate is not for code signing
	ReasonSCT              Reason = "sct"                  // no valid SCT from a trusted CT log
	ReasonArtifactMismatch Reason = "artifact-mismatch"    // bundle signs a different file
	ReasonSignature        Reason = "bad-signature"        // signature does not verify with the certificate key
	ReasonTlogBody         Reason = "tlog-body-mismatch"   // Rekor entry records a different signature, key or digest
	ReasonSET              Reason = "bad-set"              // signed entry timestamp missing or invalid
	ReasonInclusionProof   Reason = "bad-inclusion-proof"  // inclusion proof missing or does not reach its root
	ReasonCheckpoint       Reason = "bad-checkpoint"       // checkpoint missing, badly signed or for another tree
)

// Error is a refusal. Error() is one line; Detail holds extra lines worth printing (the
// trusted root's validity windows on a stale root).
type Error struct {
	Reason Reason
	Msg    string
	Detail []string
	Err    error
}

func (e *Error) Error() string { return e.Msg }
func (e *Error) Unwrap() error { return e.Err }

func fail(r Reason, err error, format string, a ...any) *Error {
	return &Error{Reason: r, Msg: fmt.Sprintf(format, a...), Err: err}
}

// Options names the inputs. Identity and Issuer are required and matched exactly.
type Options struct {
	ArtifactPath    string // checksums.txt
	BundlePath      string
	TrustedRootPath string
	Identity        string
	Issuer          string
}

// Policy is the required signer.
type Policy struct {
	Identity string // certificate SAN (URI or email), matched byte for byte
	Issuer   string // OIDC issuer extension, matched byte for byte
}

// Result describes a verified signature.
type Result struct {
	Identity string
	Issuer   string
	SignedAt time.Time // Rekor integrated time, trusted through the signed entry timestamp
	LogIndex int64
	Digest   [sha256.Size]byte // SHA-256 the signature was verified over: the one passed to VerifyDigest, or of the bytes VerifyArtifact read
}

// Verify verifies the bundle at opts.BundlePath over the file at opts.ArtifactPath against
// the trusted root at opts.TrustedRootPath. A nil error means every check passed; any
// refusal is an *Error.
func Verify(opts Options) (*Result, error) {
	if opts.Identity == "" || opts.Issuer == "" {
		return nil, fail(ReasonInput, nil, "a certificate identity and an OIDC issuer are both required")
	}
	artifact, err := readCapped("signed file", opts.ArtifactPath, maxArtifactSize)
	if err != nil {
		return nil, fail(ReasonInput, err, "read %s: %v", opts.ArtifactPath, err)
	}
	return VerifyArtifact(artifact, opts)
}

// VerifyArtifact is Verify over artifact, the content of the signed file the caller has
// already read; opts.ArtifactPath is not read. A caller that goes on to use the content
// (verify-release compares the release files with the checksums.txt it lists) must hand
// that same content here, so what it uses is exactly what the signature covers.
func VerifyArtifact(artifact []byte, opts Options) (*Result, error) {
	if opts.Identity == "" || opts.Issuer == "" {
		return nil, fail(ReasonInput, nil, "a certificate identity and an OIDC issuer are both required")
	}
	if int64(len(artifact)) > maxArtifactSize {
		return nil, fail(ReasonInput, nil, "signed file is larger than %d bytes", maxArtifactSize)
	}
	if opts.TrustedRootPath == "" {
		return nil, fail(ReasonRootInvalid, nil, "no trusted root given")
	}
	rootJSON, err := readCapped("trusted root", opts.TrustedRootPath, maxTrustedRootSize)
	if err != nil {
		return nil, fail(ReasonRootInvalid, err, "trusted root %s: %v", opts.TrustedRootPath, err)
	}
	bundleJSON, err := readCapped("bundle", opts.BundlePath, maxBundleSize)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fail(ReasonBundleMissing, err, "no signature bundle at %s", opts.BundlePath)
	}
	if err != nil {
		return nil, fail(ReasonBundleInvalid, err, "bundle %s: %v", opts.BundlePath, err)
	}
	return VerifyDigest(sha256.Sum256(artifact), bundleJSON, rootJSON, Policy{Identity: opts.Identity, Issuer: opts.Issuer})
}

// VerifyDigest verifies a Sigstore bundle (JSON) over the artifact whose SHA-256 is digest,
// against a Sigstore trusted root (JSON), requiring the signer in pol.
func VerifyDigest(digest [sha256.Size]byte, bundleJSON, rootJSON []byte, pol Policy) (*Result, error) {
	st, err := prepare(digest, bundleJSON, rootJSON, pol)
	if err != nil {
		return nil, err
	}
	if err := run(st, checks); err != nil {
		return nil, err
	}
	return &Result{Identity: pol.Identity, Issuer: pol.Issuer, SignedAt: st.integratedTime, LogIndex: st.entry.LogIndex, Digest: digest}, nil
}

func prepare(digest [sha256.Size]byte, bundleJSON, rootJSON []byte, pol Policy) (*state, error) {
	if pol.Identity == "" || pol.Issuer == "" {
		return nil, fail(ReasonInput, nil, "a certificate identity and an OIDC issuer are both required")
	}
	tr, err := parseTrustedRoot(rootJSON)
	if err != nil {
		return nil, err
	}
	b, err := parseBundle(bundleJSON)
	if err != nil {
		return nil, err
	}
	st := &state{digest: digest, root: tr, bundle: b, policy: pol}
	if len(b.entries) == 1 {
		st.entry = b.entries[0]
		st.integratedTime = time.Unix(st.entry.IntegratedTime, 0).UTC()
	}
	return st, nil
}

// run applies cs in order and returns the first refusal. The transparency-log entry check
// comes first because every later check reads the entry or its integrated time.
func run(st *state, cs []check) error {
	for _, c := range cs {
		if err := c.fn(st); err != nil {
			return err
		}
	}
	return nil
}

func readCapped(what, path string, limit int64) ([]byte, error) {
	f, _, err := regularfile.Open(what, path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", what, limit)
	}
	return data, nil
}
