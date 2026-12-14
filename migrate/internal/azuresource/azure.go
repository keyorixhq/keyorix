// Package azuresource reads secrets from an Azure Key Vault. GetSecret-equivalent read logic
// (empty-value rejection, response hardening) is ported from internal/connect/azurekv.go —
// migrate cannot import internal/connect (module boundary, docs/design-keyorix-migrate.md) —
// but this package additionally LISTS every secret in the vault (paginated), which azurekv.go's
// single-ref GetSecret never needed to do.
package azuresource

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/keyorixhq/keyorix/migrate/internal/cloudentry"
	"github.com/keyorixhq/keyorix/migrate/internal/httpsafe"
	"github.com/keyorixhq/keyorix/migrate/internal/splitjson"
)

// maxListPages bounds how many list pages List follows. Each page's next link is supplied by the
// server, so a hostile or broken endpoint could otherwise extend the chain forever. A page holds
// 25 secrets by default, so 5000 pages (125,000 secrets) is far above any real vault.
const maxListPages = 5000

// maxListedSecrets bounds how many listed items List accepts in total, counted before the
// NamePrefix filter. The page cap alone does not bound the work: a page's size is chosen by the
// server, and every listed item that passes the filter costs one GetSecret call and its result
// kept in memory, so a hostile or redirected endpoint (a custom VaultURL) could keep List reading
// without limit. 500,000 matches gcpsource's ceiling.
const maxListedSecrets = 500_000

// Config holds every Azure Key Vault setting a Client needs. Credentials always come from the
// ambient Azure identity chain (managed identity / workload identity / env / CLI) via
// DefaultAzureCredential — never a Keyorix config field or CLI flag, matching
// internal/connect/azurekv.go's precedent.
type Config struct {
	VaultURL   string // required; the vault base URL, e.g. https://myvault.vault.azure.net/.
	NamePrefix string // optional; only secret names with this prefix are imported.
	// SplitJSON imports each top-level key of a JSON-object secret value as its own Keyorix
	// secret (Name field <secret>-<key>) instead of the whole string as one secret.
	SplitJSON bool
}

// azAPI is the slice of the Key Vault secrets client this package uses — an interface seam so
// it is unit-tested with a fake, matching internal/connect/azurekv.go's azSecretGetter
// precedent (extended here with the list pager, which that single-ref connector never needed).
type azAPI interface {
	NewListSecretPropertiesPager(options *azsecrets.ListSecretPropertiesOptions) *runtime.Pager[azsecrets.ListSecretPropertiesResponse]
	GetSecret(ctx context.Context, name, version string, options *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error)
}

// Client lists and reads secrets from an Azure Key Vault.
type Client struct {
	cfg Config
	// newClient builds an azAPI; nil uses the real Key Vault client with DefaultAzureCredential.
	// Tests inject a fake.
	newClient func(ctx context.Context) (azAPI, error)
}

// New builds a Client. It performs no network call — credential/vault-URL problems surface
// clearly at the first real call instead.
func New(cfg Config) *Client {
	return &Client{cfg: cfg}
}

func (c *Client) client(ctx context.Context) (azAPI, error) {
	if c.newClient != nil {
		return c.newClient(ctx)
	}
	if c.cfg.VaultURL == "" {
		return nil, fmt.Errorf("azure-key-vault: vault URL is required")
	}
	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("azure-key-vault: default credential: %w", err)
	}
	cl, err := azsecrets.NewClient(c.cfg.VaultURL, cred, &azsecrets.ClientOptions{
		ClientOptions: azcore.ClientOptions{
			Transport: httpsafe.AzureClient(),
		},
	})
	if err != nil {
		return nil, fmt.Errorf("azure-key-vault: new client: %w", err)
	}
	return cl, nil
}

// List lists every secret in the vault (optionally restricted to names with cfg.NamePrefix),
// reads each enabled one's current value, and returns it as a cloudentry.Entry — or, when a
// secret can't or shouldn't be imported (disabled, no value, or a read error), as a
// cloudentry.Skipped with a reason. Matches awssource.Client.List's "report, don't drop"
// convention.
func (c *Client) List(ctx context.Context) ([]cloudentry.Entry, []cloudentry.Skipped, error) {
	cl, err := c.client(ctx)
	if err != nil {
		return nil, nil, err
	}

	var entries []cloudentry.Entry
	var skipped []cloudentry.Skipped
	pager := cl.NewListSecretPropertiesPager(nil)
	seenLinks := make(map[[sha256.Size]byte]struct{})
	listed := 0
	for pageNum := 1; pager.More(); pageNum++ {
		if pageNum > maxListPages {
			return nil, nil, fmt.Errorf("azure-key-vault: list secrets: more than %d pages of results; refusing to follow the pagination chain further", maxListPages)
		}
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, nil, statusOnlyError(err, "azure-key-vault: list secrets")
		}
		// The next-page link is server-supplied. Only a digest of each is kept, and the link
		// is never put into an error.
		if page.NextLink != nil && *page.NextLink != "" {
			digest := sha256.Sum256([]byte(*page.NextLink))
			if _, dup := seenLinks[digest]; dup {
				return nil, nil, errors.New("azure-key-vault: list secrets: the server repeated a next-page link; refusing to loop")
			}
			seenLinks[digest] = struct{}{}
		}
		for _, p := range page.Value {
			if listed++; listed > maxListedSecrets {
				return nil, nil, fmt.Errorf("azure-key-vault: list secrets: more than %d secrets listed; refusing to read further", maxListedSecrets)
			}
			if p == nil || p.ID == nil {
				continue
			}
			name := listedSecretName(p.ID)
			if name == "" {
				skipped = append(skipped, cloudentry.Skipped{Locator: c.locator("<unnamed>"), Reason: "listed secret ID has no name"})
				continue
			}
			if c.cfg.NamePrefix != "" && !strings.HasPrefix(name, c.cfg.NamePrefix) {
				continue
			}
			locator := c.locator(name)
			// The "disabled secret" case: a secret whose current version has been explicitly
			// disabled must be reported as skipped, not silently imported nor silently dropped
			// — GetSecret would still happily return an disabled secret's value (Key Vault's
			// enabled flag only gates the DATA-PLANE default-version resolution used by other
			// consumers, not this direct-by-name-and-version read), so this check has to
			// happen here, from the listed properties, not be inferred from a read failure.
			if p.Attributes != nil && p.Attributes.Enabled != nil && !*p.Attributes.Enabled {
				skipped = append(skipped, cloudentry.Skipped{Locator: locator, Reason: "secret is disabled"})
				continue
			}
			es, skip, err := c.readSecret(ctx, cl, name, locator)
			if err != nil {
				return nil, nil, err
			}
			if skip != nil {
				skipped = append(skipped, *skip)
				continue
			}
			entries = append(entries, es...)
		}
	}
	return entries, skipped, nil
}

// listedSecretName returns the secret name carried by a listed ID, or "" when the
// ID has no name. azsecrets.ID.Name() dereferences a nil pointer when the ID parses
// to fewer than two path segments or does not parse as a URL (an empty string, a
// bare host, "%zz"), and the ID is server-controlled, so a hostile or impersonated
// vault could crash the migration with a single list entry. Mirror the SDK's own
// split and refuse before calling Name(): an entry without a name is skipped, as
// an empty name already is.
func listedSecretName(id *azsecrets.ID) string {
	u, err := url.Parse(string(*id))
	if err != nil {
		return ""
	}
	if len(strings.Split(strings.TrimPrefix(u.Path, "/"), "/")) < 2 {
		return ""
	}
	return id.Name()
}

// statusOnlyError wraps an SDK call's error for the caller. An *azcore.ResponseError is
// reported by its status code only: its Error() text carries the full response body, and a
// vault, proxy or impersonating endpoint answering with a non-200 status (a 403/5xx echoing
// the secret, a 203/206 carrying the real body) would otherwise put the secret value into
// the error keyorix-migrate prints. ErrorCode is left out too: it comes from the
// x-ms-error-code header or the body, both server-controlled. httpsafe.AzureClient scrubs
// those bodies as well; this holds even when a caller supplies another transport. Any other
// error is wrapped unchanged.
func statusOnlyError(err error, what string) error {
	if re, ok := errors.AsType[*azcore.ResponseError](err); ok {
		return fmt.Errorf("%s: unexpected status %d", what, re.StatusCode)
	}
	return fmt.Errorf("%s: %w", what, err)
}

func (c *Client) locator(name string) string {
	return fmt.Sprintf("azure-key-vault:%s/%s", strings.TrimSuffix(c.cfg.VaultURL, "/"), name)
}

// readSecret fetches one secret's current (latest) value and turns it into one or more
// cloudentry.Entry (more than one only when SplitJSON explodes a JSON object), or a Skipped
// with a reason.
func (c *Client) readSecret(ctx context.Context, cl azAPI, name, locator string) ([]cloudentry.Entry, *cloudentry.Skipped, error) {
	out, err := cl.GetSecret(ctx, name, "", nil)
	if err != nil {
		return nil, nil, statusOnlyError(err, fmt.Sprintf("azure-key-vault: get %q", name))
	}

	// Value != nil alone is not "has a value" -- the same class of bug
	// internal/connect/azurekv.go's GetSecret was fixed for: a response body like
	// {"value":""} decodes to a non-nil pointer to "", which must not be treated as a real
	// secret.
	if out.Value == nil || *out.Value == "" {
		return nil, &cloudentry.Skipped{Locator: locator, Reason: "secret has no value"}, nil
	}

	value := *out.Value
	version := ""
	if out.ID != nil {
		version = out.ID.Version()
	}
	createdAt := ""
	if out.Attributes != nil && out.Attributes.Created != nil {
		createdAt = out.Attributes.Created.UTC().Format(time.RFC3339)
	}

	if c.cfg.SplitJSON {
		if fields, ok := splitjson.Object(value); ok {
			entries := make([]cloudentry.Entry, 0, len(fields))
			for _, f := range fields {
				entries = append(entries, cloudentry.Entry{
					RawName:   name,
					Field:     f.Key,
					Value:     f.Value,
					Version:   version,
					CreatedAt: createdAt,
					Locator:   locator + "#" + f.Key,
				})
			}
			if len(entries) > 0 {
				return entries, nil, nil
			}
		}
	}
	return []cloudentry.Entry{{RawName: name, Value: value, Version: version, CreatedAt: createdAt, Locator: locator}}, nil, nil
}
