// Package vaultsource reads a HashiCorp Vault (or OpenBao) KV tree over Vault's HTTP API —
// no Vault SDK dependency, matching cli/cmd/secret/source_vault.go and
// internal/connect/vault.go's precedent of a small hand-rolled client for a KV read/list.
// This tool needs more than either existing client: recursive-tree KV v1/v2 walk (ported from
// source_vault.go), mount-version resolution via Vault's own mounts API rather than
// response-shape sniffing (ported from internal/connect/vault.go, see resolveKVMountVersion's
// doc comment), plus AppRole auth and Vault Enterprise/OpenBao namespace support (new — neither
// existing client has either). See docs/design-keyorix-migrate.md's "Vault client" section for
// which parts are ported vs. new.
package vaultsource

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/keyorixhq/keyorix/migrate/internal/httpsafe"
	"github.com/keyorixhq/keyorix/migrate/internal/splitjson"
)

// clientTimeout bounds every request this client makes to a configured Vault server, matching
// source_vault.go's vaultClientTimeout precedent (#G71 sibling).
const clientTimeout = 30 * time.Second

// maxResponseBytes caps how much of a Vault HTTP response body this client reads into memory,
// matching source_vault.go's maxVaultResponseBytes precedent -- generous enough for large KV
// trees/secrets, still bounded against a malicious or misbehaving Vault response.
const maxResponseBytes = 10 << 20 // 10MB

// maxSecretTokens bounds how many JSON tokens (delimiters, keys and values) one secret READ
// response may hold before read decodes it. A secret's fields decode into a map of raw values and each
// becomes an Entry, so the decode cost follows the token count, not the byte count: a 7.5MB
// answer of 60,000 values nested 16 objects deep allocated about 520MB (462MB live at once), and
// one of 540,000 tiny fields about 400MB, while a 7.5MB plain string value costs about 46MB.
// 100,000 tokens is about 50,000 fields, far above any real secret (Vault's default integrated
// storage caps one entry at 1MiB, and KV v2 custom_metadata at 64 keys), and caps the decode at
// tens of MB. A plain string value counts as one token whatever its length, so large legitimate
// secrets are not affected. Past the limit the leaf is reported as Skipped, never decoded. See
// INV-VAULTSOURCE-read-decode-bounded.
const maxSecretTokens = 100_000

// maxWalkDepth bounds how deep Walk recurses into a KV tree. A hostile or misconfigured Vault
// that returns a folder key at every level (LIST /a -> ["b/"], LIST /a/b -> ["b/"], ...) would
// otherwise drive unbounded-depth recursion -> unbounded requests and stack growth. 64 is far
// deeper than any realistic operator KV layout (Vault's own UI and most tooling treat paths
// this deep as pathological), so hitting it means the tree is adversarial, not legitimate.
// See INV-VAULTSOURCE-walk-depth-bounded.
const maxWalkDepth = 64

// maxWalkLists bounds how many folders one Walk lists in total. maxWalkDepth bounds the depth but
// not the breadth: a server that lists two folders at every level describes a tree with 2^64
// nodes. 100,000 folders is far above any real KV layout.
const maxWalkLists = 100_000

// maxWalkRequests bounds the total requests (folder LISTs plus leaf READs) one Walk makes.
// maxWalkLists does not bound leaves: a server that answers one LIST with a very large key list,
// or lists many leaves in each of the permitted folders, makes Walk issue a READ per key. Twice
// maxWalkLists leaves room for a full folder budget plus as many leaf reads, far above any real
// KV layout.
const maxWalkRequests = 2 * maxWalkLists

// walkLimits are the folder and request ceilings one Walk enforces; a zero field means the
// package constant. Only tests set them (on Client), so a hostile-server test can reach a ceiling
// in a few requests instead of 100,000 or 200,000: the same pattern as healthscan's walkLimits.
// The depth ceiling stays the constant. TestWalkLimitsDefaultToTheConstants pins the defaults.
type walkLimits struct {
	lists, requests int
}

func (l walkLimits) withDefaults() walkLimits {
	if l.lists == 0 {
		l.lists = maxWalkLists
	}
	if l.requests == 0 {
		l.requests = maxWalkRequests
	}
	return l
}

// walkState carries the per-Walk request counters and the ceilings they are held to.
type walkState struct {
	lists    int
	requests int
	limits   walkLimits
}

// request counts one HTTP request against the per-Walk ceiling.
func (s *walkState) request() error {
	if s.requests++; s.requests > s.limits.requests {
		return fmt.Errorf("vault KV tree needs more than %d requests (folder lists plus secret reads) — refusing to continue (a Vault that names a very large number of keys would otherwise drive an unbounded number of requests)", s.limits.requests)
	}
	return nil
}

// Config holds every connection/auth setting a Client needs. Exactly one of Token or
// (RoleID, SecretID) must be set; namespace and KV version are optional (KV version is
// auto-detected per mount when zero, via resolveKVMountVersion).
type Config struct {
	Addr      string
	Namespace string // Vault Enterprise / OpenBao; sent as X-Vault-Namespace on every request.
	Mount     string // KV mount path, e.g. "secret".

	Token string // direct token auth.

	RoleID   string // AppRole auth (used when Token == "").
	SecretID string

	// CACertPath / CACertDir configure the TLS trust root for an on-prem or air-gapped Vault
	// signed by an internal CA (PR #2077 review item 1) -- matching Vault's own $VAULT_CACERT/
	// $VAULT_CAPATH convention. When either is set, RootCAs is built ONLY from the given
	// cert(s), replacing (not appending to) the system trust store -- pinning to a specific CA
	// is the point, the same reason validateConnectorURL-adjacent code in this repo never adds
	// a skip-verify escape hatch. Deliberately NO InsecureSkipVerify option exists anywhere in
	// this package.
	CACertPath string
	CACertDir  string
}

// Client talks to a Vault KV engine over HTTP.
type Client struct {
	addr      string
	namespace string
	mount     string
	token     string
	hc        *http.Client

	// mountVersionMu guards mountVersion: a per-client cache of the KV mount version (1 or 2).
	// A Client targets exactly one mount (c.mount), so the version is a single constant for the
	// Client's lifetime — resolved once (0 means "not yet resolved") and reused for every path,
	// rather than re-queried per read/list. Querying the mount directly (not sniffing response
	// shape) is ported from internal/connect/vault.go's resolveKVMountVersion; see its doc
	// comment there for why that is required for correctness, not just a performance nicety.
	// See INV-VAULTSOURCE-mount-version-resolved-once.
	mountVersionMu sync.Mutex
	mountVersion   int

	// limits lowers the Walk folder and request ceilings; zero (every real Client) means the
	// constants. Set by tests only.
	limits walkLimits
}

// New builds a Client, performing AppRole login immediately if configured (so a bad
// role-id/secret-id fails fast at startup, not on the first KV read).
func New(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.Addr == "" {
		return nil, fmt.Errorf("vault address is required (--vault-addr or $VAULT_ADDR)")
	}
	if cfg.Token == "" && (cfg.RoleID == "" || cfg.SecretID == "") {
		return nil, fmt.Errorf("vault auth is required: --vault-token/$VAULT_TOKEN, or both --vault-role-id and --vault-secret-id")
	}

	tlsConfig, err := buildTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{
		Timeout: clientTimeout,
		// No redirect is legitimate for a fixed, operator-supplied Vault address — see
		// source_vault.go's refuseVaultRedirect / internal/connect/vault.go's
		// refuseRedirect for the shared rationale (a compromised/misconfigured Vault
		// must never receive the live token via a followed 3xx to another host).
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	var base http.RoundTripper
	if tlsConfig != nil {
		base = &http.Transport{TLSClientConfig: tlsConfig}
	}
	// Vault's rate-limit quotas answer 429 (and a sealed/standby node 503): retry with backoff,
	// honouring Retry-After. The total wait stays under clientTimeout, which bounds the whole
	// request including the retries, so giving up reports the rate limit, not a bare timeout.
	hc.Transport = httpsafe.RetryTransport{Base: base, MaxTotalWait: clientTimeout * 2 / 3}

	c := &Client{
		addr:      strings.TrimRight(cfg.Addr, "/"),
		namespace: cfg.Namespace,
		mount:     strings.Trim(cfg.Mount, "/"),
		hc:        hc,
	}

	if cfg.Token != "" {
		c.token = cfg.Token
		return c, nil
	}
	token, err := c.appRoleLogin(ctx, cfg.RoleID, cfg.SecretID)
	if err != nil {
		return nil, fmt.Errorf("vault AppRole login: %w", err)
	}
	c.token = token
	return c, nil
}

// buildTLSConfig returns nil (use Go's default system trust store) when neither CACertPath nor
// CACertDir is set, or a *tls.Config whose RootCAs is built EXCLUSIVELY from the given
// cert(s) otherwise — matching Vault's own $VAULT_CACERT/$VAULT_CAPATH semantics (pin to a
// specific CA, don't merge with the system store). See Config's doc comment for why this
// package has no skip-verify escape hatch.
func buildTLSConfig(cfg Config) (*tls.Config, error) {
	if cfg.CACertPath == "" && cfg.CACertDir == "" {
		return nil, nil
	}
	pool := x509.NewCertPool()
	if cfg.CACertPath != "" {
		pem, err := os.ReadFile(cfg.CACertPath) // #nosec G304 -- operator-supplied CA cert path, a CLI flag, not user/network input
		if err != nil {
			return nil, fmt.Errorf("read --vault-cacert %q: %w", cfg.CACertPath, err)
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("--vault-cacert %q contains no usable PEM certificates", cfg.CACertPath)
		}
	}
	if cfg.CACertDir != "" {
		entries, err := os.ReadDir(cfg.CACertDir)
		if err != nil {
			return nil, fmt.Errorf("read --vault-capath %q: %w", cfg.CACertDir, err)
		}
		loaded := 0
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			pem, err := os.ReadFile(filepath.Join(cfg.CACertDir, e.Name())) // #nosec G304 -- operator-supplied CA directory, a CLI flag, not user/network input
			if err != nil {
				return nil, fmt.Errorf("read %q in --vault-capath: %w", e.Name(), err)
			}
			if pool.AppendCertsFromPEM(pem) {
				loaded++
			}
		}
		if loaded == 0 {
			return nil, fmt.Errorf("--vault-capath %q contains no usable PEM certificates", cfg.CACertDir)
		}
	}
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
}

// appRoleLogin exchanges an AppRole role-id/secret-id pair for a client token via
// POST {addr}/v1/auth/approle/login. New code — neither source_vault.go nor
// internal/connect/vault.go supports AppRole; both are token-only.
func (c *Client) appRoleLogin(ctx context.Context, roleID, secretID string) (string, error) {
	body, err := json.Marshal(struct {
		RoleID   string `json:"role_id"`
		SecretID string `json:"secret_id"`
	}{RoleID: roleID, SecretID: secretID})
	if err != nil {
		return "", fmt.Errorf("build AppRole login body: %w", err)
	}

	reqURL := c.addr + "/v1/auth/approle/login"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, strings.NewReader(string(body)))
	if err != nil {
		return "", fmt.Errorf("build AppRole login request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	c.setCommonHeaders(req, "")

	resp, err := c.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("AppRole login request failed: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	// Only 200 is a successful login, as in do()/doRawRead(): an un-followed 3xx or another 2xx
	// must not have its body decoded and its client_token adopted for the whole import.
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("AppRole login returned HTTP %d (only 200 is a successful login; a 3xx is never followed and its body is never read)", resp.StatusCode)
	}
	var result struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&result); err != nil {
		return "", decodeError("decode AppRole login response", err)
	}
	if result.Auth.ClientToken == "" {
		return "", fmt.Errorf("AppRole login response carried no client_token")
	}
	return result.Auth.ClientToken, nil
}

// setCommonHeaders sets the token (when non-empty) and namespace headers every request needs.
// token is passed explicitly rather than always using c.token so appRoleLogin (which runs
// before c.token is set) can share this helper.
func (c *Client) setCommonHeaders(req *http.Request, token string) {
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if c.namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.namespace)
	}
	req.Header.Set("Accept", "application/json")
}

// Entry is one Vault KV field, ready to become a Keyorix secret. Path is the KV path (without
// mount) the value was read from; Field is the KV field name ("value" for a single-field
// leaf's own sentinel field, mirroring source_vault.go's readLeaf convention). Metadata carries
// Vault's own custom_metadata (KV v2 only) for mapping into Keyorix's metadata. Version and
// CreatedAt are KV v2's own version number and its created_time (RFC3339) -- zero/empty for
// KV v1, which has no version history. Andrei's 2026-09-25 decision (docs/design-keyorix-migrate.md
// "All-versions import (deferred)"): every imported secret records which source version it
// came from, even though only the latest version is ever imported.
type Entry struct {
	Path      string
	Field     string
	Value     string
	Metadata  map[string]string
	Version   int
	CreatedAt string
	// JSONEncoded is true when the Vault field was not a JSON string (an object, array, number or
	// bool) and Value is its compact JSON text, as splitjson renders it for the cloud sources.
	JSONEncoded bool
}

// Skipped is one KV leaf (or, for a multi-field leaf, one "path#field") Walk found but did not
// import, with a human-readable reason. Produced for a KV v2 leaf whose latest version is
// soft-deleted or destroyed (Andrei's 2026-09-25 decision: these must be reported, not silently
// dropped), and for a leaf with no fields or a field with an empty value or name (#2543, same
// rule).
type Skipped struct {
	Path   string
	Reason string
}

// SourceID is a stable identifier for this entry within this Vault, used as
// docs/design-keyorix-migrate.md's idempotency key. It intentionally excludes the token/
// credentials — only the address, mount, KV version and path/field identify "where this data
// came from," which is what must stay stable across runs with different auth.
func (e Entry) SourceID(addr, mount string, kvVersion int) string {
	field := e.Field
	if field == "" {
		field = "value"
	}
	return fmt.Sprintf("%s|%s|kv%d|%s|%s", strings.TrimRight(addr, "/"), strings.Trim(mount, "/"), kvVersion, e.Path, field)
}

// Walk recursively lists the KV tree under root and returns every field as an Entry, plus every
// leaf that was found but not imported (skipped, with a reason). allVersions=false (the
// default) reads only the current version of each leaf; allVersions=true is not yet supported
// (see docs/design-keyorix-migrate.md's "All-versions import (deferred)") and returns an error
// rather than silently behaving like allVersions=false.
func (c *Client) Walk(ctx context.Context, root string, allVersions bool) ([]Entry, []Skipped, error) {
	if allVersions {
		return nil, nil, fmt.Errorf("--all-versions is not yet supported (see docs/design-keyorix-migrate.md's \"All-versions import (deferred)\" — Keyorix's secret-version-create API isn't wired into this tool yet); omit the flag to import the latest version of each secret")
	}
	var entries []Entry
	var skipped []Skipped
	if err := c.walk(ctx, strings.Trim(root, "/"), 0, c.newWalkState(), &entries, &skipped); err != nil {
		return nil, nil, err
	}
	return entries, skipped, nil
}

// newWalkState starts one Walk's counters under this Client's ceilings.
func (c *Client) newWalkState() *walkState {
	return &walkState{limits: c.limits.withDefaults()}
}

func (c *Client) walk(ctx context.Context, prefix string, depth int, st *walkState, out *[]Entry, skipped *[]Skipped) error {
	if depth > maxWalkDepth {
		return fmt.Errorf("vault KV tree exceeds the maximum walk depth of %d — refusing to recurse further (a Vault that returns a folder at every level would otherwise drive unbounded recursion)", maxWalkDepth)
	}
	if st.lists++; st.lists > st.limits.lists {
		return fmt.Errorf("vault KV tree has more than %d folders — refusing to list further (a Vault that lists several folders at every level would otherwise drive an unbounded number of requests)", st.limits.lists)
	}
	if err := st.request(); err != nil {
		return err
	}
	keys, err := c.list(ctx, prefix)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return c.readLeaf(ctx, st, prefix, out, skipped)
	}
	for _, k := range keys {
		var child string
		if prefix != "" {
			child = prefix + "/" + strings.TrimSuffix(k, "/")
		} else {
			child = strings.TrimSuffix(k, "/")
		}
		if strings.HasSuffix(k, "/") {
			if err := c.walk(ctx, child, depth+1, st, out, skipped); err != nil {
				return err
			}
			continue
		}
		if err := c.readLeaf(ctx, st, child, out, skipped); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) readLeaf(ctx context.Context, st *walkState, path string, out *[]Entry, skipped *[]Skipped) error {
	if err := st.request(); err != nil {
		return err
	}
	r, err := c.read(ctx, path)
	if err != nil {
		return err
	}
	if r.skipReason != "" {
		*skipped = append(*skipped, Skipped{Path: path, Reason: r.skipReason})
		return nil
	}
	if r.fields == nil {
		return nil // never existed / 404 — nothing to report, not a skip.
	}
	if len(r.fields) == 0 {
		// The leaf exists (a 200 read decoded a non-null, empty data object) but holds no
		// fields at all — reported, not silently dropped (#2543).
		*skipped = append(*skipped, Skipped{Path: path, Reason: emptyLeafSkipReason})
		return nil
	}
	if len(r.fields) == 1 {
		if v, ok := r.fields["value"]; ok {
			if isEmptyFieldValue(v) {
				*skipped = append(*skipped, Skipped{Path: path, Reason: emptyValueSkipReason})
				return nil
			}
			*out = append(*out, Entry{Path: path, Field: "", Value: splitjson.Text(v), JSONEncoded: !isJSONString(v), Metadata: r.metadata, Version: r.version, CreatedAt: r.createdAt})
			return nil
		}
	}
	for k, v := range r.fields {
		if k == "" {
			*skipped = append(*skipped, Skipped{Path: path + "#", Reason: emptyFieldNameSkipReason})
			continue
		}
		if isEmptyFieldValue(v) {
			*skipped = append(*skipped, Skipped{Path: path + "#" + k, Reason: emptyValueSkipReason})
			continue
		}
		*out = append(*out, Entry{Path: path, Field: k, Value: splitjson.Text(v), JSONEncoded: !isJSONString(v), Metadata: r.metadata, Version: r.version, CreatedAt: r.createdAt})
	}
	return nil
}

// emptyValueSkipReason / emptyFieldNameSkipReason are the Skipped reasons for a KV field this
// tool cannot carry over faithfully (#2543). Keyorix has no empty-value secret to map an empty
// Vault value onto, and a field with no name has no target name to derive -- so both are
// refused, but always reported in the plan/report, never silently dropped: an absent row is
// indistinguishable from a path that never existed.
const (
	emptyValueSkipReason     = "field has an empty value (Keyorix cannot store an empty secret) — not imported"
	emptyFieldNameSkipReason = "field has an empty name (no Keyorix secret name can be derived) — not imported"
	emptyLeafSkipReason      = "secret has no fields (nothing to import)"
)

// responseTooLargeSkipReason / tooManyTokensSkipReason are the Skipped reasons for a READ answer
// this tool refuses to decode (see maxResponseBytes and maxSecretTokens). They name the limit and
// never the server's bytes; the leaf's path is in Skipped.Path.
var (
	responseTooLargeSkipReason = fmt.Sprintf("Vault answer is larger than the %d MiB read limit — not imported", maxResponseBytes>>20)
	tooManyTokensSkipReason    = fmt.Sprintf("secret has more than %d JSON tokens (field names, values, nesting) — not imported", maxSecretTokens)
)

// isEmptyFieldValue reports whether a raw KV field value carries no data: the empty string or a
// JSON null. A null is treated as empty rather than rendered as text.
func isEmptyFieldValue(v json.RawMessage) bool {
	if string(v) == "null" {
		return true
	}
	var s string
	return json.Unmarshal(v, &s) == nil && s == ""
}

// isJSONString reports whether a raw KV field value is a JSON string (stored as its own content);
// anything else is stored as its JSON text.
func isJSONString(v json.RawMessage) bool {
	return len(v) > 0 && v[0] == '"'
}

// list returns the child keys at path (sub-paths end in "/"); a 404 means path is not a
// listable folder and yields no keys.
func (c *Client) list(ctx context.Context, path string) ([]string, error) {
	kvVersion, err := c.resolveKVMountVersion(ctx, path)
	if err != nil {
		return nil, err
	}
	reqURL := c.metadataURL(path, kvVersion) + "?list=true"
	var body struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	status, err := c.do(ctx, http.MethodGet, reqURL, &body)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	return body.Data.Keys, nil
}

// readResult is what read() found at one KV leaf path.
type readResult struct {
	fields    map[string]json.RawMessage
	metadata  map[string]string
	version   int
	createdAt string
	// skipReason is non-empty when the leaf's latest version is soft-deleted or destroyed
	// (KV v2 only) -- fields/metadata/version/createdAt are meaningless in that case.
	skipReason string
}

// read returns what's at a KV leaf path. A 404 (the path never held a secret) yields a zero
// readResult with no error and no skipReason -- there is nothing to report. A KV v2 leaf whose
// latest version is soft-deleted or destroyed is a 200 OK with null data (see the comment
// below); read reports it via skipReason rather than silently treating it as absent, per
// Andrei's 2026-09-25 decision.
func (c *Client) read(ctx context.Context, path string) (readResult, error) {
	kvVersion, err := c.resolveKVMountVersion(ctx, path)
	if err != nil {
		return readResult{}, err
	}
	// A soft-deleted or destroyed KV v2 version's data read is HTTP 404, not 200 -- verified
	// directly against a real Vault 1.15 server (the body carries the same {"data": null,
	// "metadata": {...}} envelope a 200 read would, just under a 404 status). The existing
	// comments in internal/connect/vault.go's GetSecret and cli/cmd/secret/source_vault.go
	// claiming "200 OK, not 404" for this case do not match observed behavior -- this package
	// does not inherit that assumption; it reads the body on both 200 and 404 and lets the
	// decoded metadata (not the status code) decide what happened. A genuinely nonexistent
	// path is also a 404, but with an {"errors":[]} body carrying no "data" key at all.
	status, raw, err := c.doRawRead(ctx, c.dataURL(path, kvVersion))
	if errors.Is(err, errResponseTooLarge) {
		return readResult{skipReason: responseTooLargeSkipReason}, nil
	}
	if err != nil {
		return readResult{}, err
	}
	if kvVersion == 1 && status == http.StatusNotFound {
		return readResult{}, nil // KV v1 has no version history; 404 always means absent.
	}
	ok, err := withinTokenLimit(raw, maxSecretTokens)
	if err != nil {
		return readResult{}, decodeError("decode vault read response", err)
	}
	if !ok {
		return readResult{skipReason: tooManyTokensSkipReason}, nil
	}

	if kvVersion == 1 {
		var v1 struct {
			Data map[string]json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(raw, &v1); err != nil {
			return readResult{}, decodeError("decode vault read response", err)
		}
		return readResult{fields: v1.Data}, nil
	}

	// KV v2: the secret lives at data.data; data.metadata carries the version number,
	// created_time, custom_metadata, and (when the latest version has no live data)
	// deletion_time/destroyed. Unmarshaling a genuinely-absent path's {"errors":[]} body into
	// this struct leaves every field at its zero value (no "data" key to match), which is
	// exactly how "never existed" is told apart from "soft-deleted"/"destroyed" below: the
	// former has an all-zero metadata, the latter always has at least Version set (Vault
	// version numbers start at 1).
	var v2 struct {
		Data struct {
			Data     json.RawMessage `json:"data"`
			Metadata struct {
				CustomMetadata map[string]string `json:"custom_metadata"`
				Version        int               `json:"version"`
				CreatedTime    string            `json:"created_time"`
				DeletionTime   string            `json:"deletion_time"`
				Destroyed      bool              `json:"destroyed"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &v2); err != nil {
		return readResult{}, decodeError("decode vault read response", err)
	}
	meta := v2.Data.Metadata
	if len(v2.Data.Data) == 0 || string(v2.Data.Data) == "null" {
		if meta.Version == 0 && meta.DeletionTime == "" && !meta.Destroyed {
			return readResult{}, nil // genuinely absent -- no metadata at all.
		}
		reason := fmt.Sprintf("version %d has no live data", meta.Version)
		switch {
		case meta.Destroyed:
			reason = fmt.Sprintf("version %d was destroyed", meta.Version)
		case meta.DeletionTime != "":
			reason = fmt.Sprintf("version %d was soft-deleted at %s", meta.Version, meta.DeletionTime)
		}
		return readResult{skipReason: reason}, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(v2.Data.Data, &fields); err != nil {
		return readResult{}, decodeError("decode vault KV v2 fields", err)
	}
	return readResult{
		fields:    fields,
		metadata:  meta.CustomMetadata,
		version:   meta.Version,
		createdAt: meta.CreatedTime,
	}, nil
}

// doRawRead issues an authenticated GET and returns the raw response body alongside the HTTP
// status, for both 200 and 404 (read's own logic needs the 404 body — see read's doc comment).
// Any other status is still treated as an error, matching do()'s convention.
func (c *Client) doRawRead(ctx context.Context, url string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, fmt.Errorf("build request: %w", err)
	}
	c.setCommonHeaders(req, c.token)

	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, requestError(err)
	}
	defer resp.Body.Close() //nolint:errcheck

	// Only 200 and 404 are statuses read() interprets (read's doc comment needs the 404 body).
	// Every other status — including a 3xx the client refused to follow (CheckRedirect =
	// ErrUseLastResponse) — is an error, never a parsed body: a redirect's (or any non-200's)
	// body must never be consumed as authoritative secret data. See
	// INV-VAULTSOURCE-non-2xx-read-is-an-error.
	switch resp.StatusCode {
	case http.StatusForbidden:
		return resp.StatusCode, nil, fmt.Errorf("vault denied access (HTTP 403) for %s — check token/AppRole permissions", url)
	case http.StatusOK, http.StatusNotFound:
		// fall through and read the body
	default:
		return resp.StatusCode, nil, fmt.Errorf("vault returned HTTP %d for %s (only 200 and 404 are accepted; a 3xx redirect is never followed and its body is never read as a secret)", resp.StatusCode, url)
	}
	// Read one byte past the limit so an oversized answer is told apart from a complete one; a
	// silently truncated body would only fail later as an unexplained JSON decode error.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("read response: %w", err)
	}
	if len(body) > maxResponseBytes {
		return resp.StatusCode, nil, errResponseTooLarge
	}
	return resp.StatusCode, body, nil
}

// errResponseTooLarge is doRawRead's error for a READ answer longer than maxResponseBytes; read
// reports the leaf as Skipped with responseTooLargeSkipReason instead of aborting the Walk.
var errResponseTooLarge = errors.New("vault read response exceeds the read limit")

// errInvalidReadJSON is withinTokenLimit's error for an answer it cannot read to the end of one
// complete JSON value. It carries no server bytes: jsontext's own error names the offending
// character and the JSON path, which are the server's field names.
var errInvalidReadJSON = errors.New("answer is not one complete JSON value")

// withinTokenLimit reports whether the JSON in raw holds at most limit tokens. It streams the
// tokens and stops at the limit, so its own cost stays bounded whatever raw holds. It fails
// closed: true only once one complete value has been read to its end, errInvalidReadJSON for
// any answer it cannot read that far, so nothing it did not count is ever decoded.
func withinTokenLimit(raw []byte, limit int) (bool, error) {
	// jsontext reads a *bytes.Buffer in place and its tokens do not copy strings, so a large
	// legitimate string value costs no extra allocation here. The two options match the syntax
	// encoding/json accepts; without them a duplicate name or an invalid UTF-8 byte would stop
	// the count while the decode that follows still reads the whole answer.
	dec := jsontext.NewDecoder(bytes.NewBuffer(raw),
		jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	for n := 0; ; n++ {
		if _, err := dec.ReadToken(); err != nil {
			if err == io.EOF && n > 0 {
				return true, nil
			}
			return false, errInvalidReadJSON
		}
		if n >= limit {
			return false, nil
		}
	}
}

// resolveKVMountVersion determines whether the mount serving path is KV v1 or v2 by querying
// Vault's sys/internal/ui/mounts/<path> API directly, exactly as internal/connect/vault.go
// does (ported unchanged — see that file's doc comment for the two response-shape-sniffing
// bugs this avoids: a v1 secret whose own fields are literally named "data"/"metadata", and a
// soft-deleted v2 version's null-data envelope). A Client targets exactly one mount, so the
// version is resolved at most once and then reused for every path (c.mountVersion), rather than
// issuing a redundant mounts round-trip before each list/read. See
// INV-VAULTSOURCE-mount-version-resolved-once.
func (c *Client) resolveKVMountVersion(ctx context.Context, path string) (int, error) {
	c.mountVersionMu.Lock()
	if c.mountVersion != 0 {
		v := c.mountVersion
		c.mountVersionMu.Unlock()
		return v, nil
	}
	c.mountVersionMu.Unlock()

	full := c.mount
	if path != "" {
		full = c.mount + "/" + path
	}
	reqURL := c.addr + "/v1/sys/internal/ui/mounts/" + escapePath(full)
	var mountResp struct {
		Data struct {
			Options struct {
				Version string `json:"version"`
			} `json:"options"`
		} `json:"data"`
	}
	if _, err := c.do(ctx, http.MethodGet, reqURL, &mountResp); err != nil {
		return 0, fmt.Errorf("resolve KV mount version: %w", err)
	}

	version := 1
	if mountResp.Data.Options.Version == "2" {
		version = 2
	}
	c.mountVersionMu.Lock()
	c.mountVersion = version
	c.mountVersionMu.Unlock()
	return version, nil
}

// decodeError wraps a JSON decode failure for the caller. encoding/json's *UnmarshalTypeError
// prints the full field path, and that path includes map keys such as custom_metadata names the
// server chose, decoded (an escape sequence arrives as a real control byte). Report the types only.
func decodeError(what string, err error) error {
	if ute, ok := errors.AsType[*json.UnmarshalTypeError](err); ok {
		return fmt.Errorf("%s: cannot unmarshal JSON %s into %s", what, ute.Value, ute.Type)
	}
	return fmt.Errorf("%s: %w", what, err)
}

// requestError wraps an error from the HTTP client for the caller. The client's *url.Error
// prints the whole request URL, and the URL's path is built from key names the Vault server
// returned in a LIST response, so a failed request (a deadline, a reset) would put server-chosen
// bytes into the error text keyorix-migrate prints (fuzz-corpus#218, same family as
// KFZ-2026-191). Only the cause is kept: the operator's own Vault address and the operation are
// not needed to read "context deadline exceeded" or "connection refused", and errors.Is/As
// through the cause still work.
func requestError(err error) error {
	if ue, ok := errors.AsType[*url.Error](err); ok && ue.Err != nil {
		err = ue.Err
	}
	return fmt.Errorf("vault request failed: %w", err)
}

// do issues an authenticated request and decodes a non-404 success body into out (when out is
// non-nil), returning the HTTP status so callers can treat 404 as "absent."
func (c *Client) do(ctx context.Context, method, url string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return 0, fmt.Errorf("build request: %w", err)
	}
	c.setCommonHeaders(req, c.token)

	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, requestError(err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		return resp.StatusCode, nil
	}
	if resp.StatusCode == http.StatusForbidden {
		return resp.StatusCode, fmt.Errorf("vault denied access (HTTP 403) for %s — check token/AppRole permissions", url)
	}
	// Any status other than 200 (and the 404 handled above) is an error, never a decoded body —
	// including a 3xx the client refused to follow: a redirect's body must never be parsed as a
	// mount/list response. See INV-VAULTSOURCE-non-2xx-read-is-an-error.
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("vault returned HTTP %d for %s (only 200 and 404 are accepted; a 3xx redirect is never followed and its body is never decoded)", resp.StatusCode, url)
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		return resp.StatusCode, nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(out); err != nil {
		return resp.StatusCode, decodeError("decode vault response", err)
	}
	return resp.StatusCode, nil
}

func (c *Client) metadataURL(path string, kvVersion int) string {
	if kvVersion == 2 {
		return c.join("metadata", path)
	}
	return c.join("", path)
}

func (c *Client) dataURL(path string, kvVersion int) string {
	if kvVersion == 2 {
		return c.join("data", path)
	}
	return c.join("", path)
}

// join assembles {addr}/v1/{mount}[/{segment}]/{path}, path-escaping the mount and path
// components per segment — ported from source_vault.go's join/escapePath, same rationale
// (Vault permits URL-significant characters in secret/key names; escaping keeps them literal
// instead of mangling the request).
func (c *Client) join(segment, path string) string {
	parts := []string{c.addr, "v1", escapePath(c.mount)}
	if segment != "" {
		parts = append(parts, segment)
	}
	if p := escapePath(path); p != "" {
		parts = append(parts, p)
	}
	return strings.Join(parts, "/")
}

func escapePath(p string) string {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}
