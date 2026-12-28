// awssts.go — the AWS STS dynamic-secret backend (ADR-035, cloud-IAM): instead of
// minting a role on a database, it calls sts:AssumeRole to hand back short-lived AWS
// credentials (AccessKeyId / SecretAccessKey / SessionToken). These are ephemeral —
// AWS enforces their expiry and they cannot be revoked or renewed, so Revoke is a
// no-op and Renew is refused (issue a fresh lease instead).
//
// #97 residual (investigated, not fixed here): AWS has no "revoke this one
// AssumeRole session" API. The one documented workaround — the IAM console's
// "Revoke active sessions" action, which attaches/updates a Deny statement
// conditioned on aws:TokenIssueTime <= <revocation timestamp> — is scoped to the
// ROLE, not to a single session: it denies EVERY session (from every principal)
// assumed before that timestamp, including other concurrent, unrelated leases
// issued from this same role_arn. Automating that from a single-lease Revoke()
// call would revoke sessions this call was never asked to touch — an
// unacceptable, uncontrolled blast radius — so it is not wired up here. This
// backend also never calls GetFederationToken or creates a per-lease IAM
// user/role (only AssumeRole, see Issue below), so there is no per-lease IAM
// object to delete either. Revoke remains a documented no-op;
// RevokeInvalidatesCredential always returns false.
//
// The encrypted "admin DSN" carries this backend's JSON config instead of a database
// connection string:
//
//	{"role_arn":"arn:aws:iam::123456789012:role/keyorix-dynamic",
//	 "region":"eu-west-1","external_id":"...","duration_seconds":3600}
//
// role_arn is required; the rest are optional. The optional creation template is used
// as an inline STS *session policy* (JSON) to further scope-down the assumed role.
// AWS credentials/region for the AssumeRole call itself come from the standard chain
// (env / instance-profile / IRSA), exactly like the KMS and S3 integrations.
//
// A noaws build (see awssts_noaws.go, ADR-109 step 6) compiles this file out
// entirely, dropping aws-sdk-go-v2/service/sts (and the transitive AWS SDK
// modules it alone pulls into this package) from the binary.
//
//go:build !noaws

package dynamic

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/keyorixhq/keyorix/internal/awstransport"
)

// stsMinDurationSeconds is the AWS AssumeRole minimum (15 minutes).
const stsMinDurationSeconds int32 = 900

// stsRoleAssumer is the slice of the STS client the engine uses — an interface seam so
// the engine is unit-tested with a fake and the SDK stays contained here.
type stsRoleAssumer interface {
	AssumeRole(ctx context.Context, in *sts.AssumeRoleInput, optFns ...func(*sts.Options)) (*sts.AssumeRoleOutput, error)
}

// AWSSTSEngine mints temporary AWS credentials via sts:AssumeRole.
type AWSSTSEngine struct {
	// newClient builds an STS client for a region; nil uses the real AWS client
	// (the standard credential chain). Tests inject a fake.
	newClient func(ctx context.Context, region string) (stsRoleAssumer, error)
}

func (e *AWSSTSEngine) BackendType() string        { return "aws-sts" }
func (e *AWSSTSEngine) SupportsNativeExpiry() bool { return true } // AWS enforces the credential TTL
func (e *AWSSTSEngine) IsEphemeralBackend() bool   { return true }

type awsSTSConfig struct {
	RoleARN         string `json:"role_arn"`
	Region          string `json:"region,omitempty"`
	ExternalID      string `json:"external_id,omitempty"`
	DurationSeconds int32  `json:"duration_seconds,omitempty"`
	// AllowedAccountID, when non-empty, pins RoleARN to this AWS account ID
	// (DYN-003) — any role_arn whose embedded account ID doesn't match is
	// refused. If empty, account-ID pinning is not configured and any
	// syntactically-valid role_arn is accepted (no restriction).
	AllowedAccountID string `json:"allowed_account_id,omitempty"`
}

func (e *AWSSTSEngine) client(ctx context.Context, region string) (stsRoleAssumer, error) {
	if e.newClient != nil {
		return e.newClient(ctx, region)
	}
	opts := []func(*awsconfig.LoadOptions) error{awstransport.LoadOption()}
	if region != "" {
		opts = append(opts, awsconfig.WithRegion(region))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("aws-sts: load AWS config: %w", err)
	}
	return sts.NewFromConfig(cfg), nil
}

func validateAWSSTSCfg(cfg awsSTSConfig) error {
	if strings.TrimSpace(cfg.RoleARN) == "" {
		return fmt.Errorf("aws-sts: role_arn is required")
	}
	// Account-ID pinning (DYN-003) is opt-in: only enforced when the operator
	// explicitly sets allowed_account_id. Deriving the "expected" account ID
	// from role_arn itself — the same value being validated — would make this
	// a tautology that can never fail, so an unset allowed_account_id simply
	// skips the check (no restriction), matching this package's other opt-in
	// allow-list fields (e.g. AllowedNamespaces in kubernetes.go).
	if cfg.AllowedAccountID != "" {
		if got := arnAccountID(cfg.RoleARN); got != cfg.AllowedAccountID {
			return fmt.Errorf("aws-sts: role ARN account ID %q does not match allowed_account_id %q",
				got, cfg.AllowedAccountID)
		}
	}
	return nil
}

func buildAssumeRoleInput(cfg awsSTSConfig, sessionName, creationTemplate string, ttl time.Duration) *sts.AssumeRoleInput {
	duration := cfg.DurationSeconds
	if duration <= 0 {
		duration = int32(ttl.Seconds())
	}
	if duration < stsMinDurationSeconds {
		duration = stsMinDurationSeconds // AWS rejects anything below 15 minutes
	}
	in := &sts.AssumeRoleInput{
		RoleArn:         aws.String(cfg.RoleARN),
		RoleSessionName: aws.String(sessionName),
		DurationSeconds: aws.Int32(duration),
	}
	if cfg.ExternalID != "" {
		in.ExternalId = aws.String(cfg.ExternalID)
	}
	if tmpl := strings.TrimSpace(creationTemplate); tmpl != "" {
		in.Policy = aws.String(tmpl) // session policy scopes the assumed role down
	}
	return in
}

func stsCredentialFields(cfg awsSTSConfig, out *sts.AssumeRoleOutput) map[string]string {
	fields := map[string]string{
		"access_key_id":     aws.ToString(out.Credentials.AccessKeyId),
		"secret_access_key": aws.ToString(out.Credentials.SecretAccessKey),
		"session_token":     aws.ToString(out.Credentials.SessionToken),
	}
	if cfg.Region != "" {
		fields["region"] = cfg.Region
	}
	if out.Credentials.Expiration != nil {
		fields["expiration"] = out.Credentials.Expiration.UTC().Format(time.RFC3339)
	}
	return fields
}

// Issue assumes the configured role and returns the temporary credential. roleName
// is the generated session name (used only as a lease label — there is nothing to
// drop on revoke). creationTemplate, when set, is an inline session policy.
func (e *AWSSTSEngine) Issue(ctx context.Context, adminDSN, creationTemplate string, ttl time.Duration) (Credential, string, error) {
	var cfg awsSTSConfig
	if err := json.Unmarshal([]byte(adminDSN), &cfg); err != nil {
		return Credential{}, "", fmt.Errorf("aws-sts: config must be JSON ({\"role_arn\":...}): %w", err)
	}
	if err := validateAWSSTSCfg(cfg); err != nil {
		return Credential{}, "", err
	}

	suffix, err := randString(12)
	if err != nil {
		return Credential{}, "", err
	}
	sessionName := "keyorix-dyn-" + suffix

	client, err := e.client(ctx, cfg.Region)
	if err != nil {
		return Credential{}, "", err
	}
	out, err := client.AssumeRole(ctx, buildAssumeRoleInput(cfg, sessionName, creationTemplate, ttl))
	if err != nil {
		return Credential{}, "", fmt.Errorf("aws-sts: assume role: %w", err)
	}
	if out.Credentials == nil {
		return Credential{}, "", fmt.Errorf("aws-sts: assume role returned no credentials")
	}
	if aws.ToString(out.Credentials.AccessKeyId) == "" || aws.ToString(out.Credentials.SecretAccessKey) == "" || aws.ToString(out.Credentials.SessionToken) == "" {
		return Credential{}, "", fmt.Errorf("aws-sts: assume role returned incomplete credentials")
	}
	return Credential{Fields: stsCredentialFields(cfg, out)}, sessionName, nil
}

// Revoke is a no-op: STS credentials self-expire and cannot be invalidated early
// without denying every other concurrent session on the same role (see the file
// header for the specific mechanism investigated and rejected).
func (e *AWSSTSEngine) Revoke(_ context.Context, _, _ string) error { return nil }

// RevokeInvalidatesCredential is always false: see the file header.
func (e *AWSSTSEngine) RevokeInvalidatesCredential(_ string) bool { return false }

// Renew is refused: an STS credential's lifetime is fixed at issue. core.RenewLease
// guards on IsEphemeralBackend before reaching here; this is a defensive backstop.
func (e *AWSSTSEngine) Renew(_ context.Context, _, _ string, _ time.Time) error {
	return fmt.Errorf("aws-sts: credentials are not renewable; issue a new lease instead")
}

// arnAccountID extracts the AWS account ID from a role ARN.
// ARN format: arn:partition:iam::account-id:role/name
// Returns empty string if the ARN is not in the expected format.
func arnAccountID(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 5 {
		return ""
	}
	return parts[4]
}

func init() {
	registerCloudEngine("aws-sts", func() (CredentialEngine, error) { return &AWSSTSEngine{}, nil })
}
