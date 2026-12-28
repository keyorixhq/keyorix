package cryptoinventory

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Inputs is everything Build needs, gathered by the caller from configuration and
// storage. It holds locations and non-secret identifiers only: file paths, an
// environment variable NAME (never its value), a KMS key ID, issuer URLs.
type Inputs struct {
	EncryptionEnabled bool
	// KeyProvider is storage.encryption.key_provider.type ("" = password).
	KeyProvider string
	// KeyProviderRef is a non-secret locator for the provider: a file path, an
	// env var name, a KMS key ID, a TPM device. For "exec" pass argv[0] only.
	KeyProviderRef    string
	FallbackProviders []string
	DEKPath           string
	DEKCreatedAt      *time.Time
	// DEKCreatedAtEstimated is true when DEKCreatedAt is the key file's mtime
	// rather than the time the database recorded for this DEK.
	DEKCreatedAtEstimated bool
	TLS                   []TLSInput
	// Transport is the live server certificate of each enabled TLS listener, read
	// from its certificate source (ADR-126 2.12), for sources whose certificate is
	// not the listeners' own cert_file (private-ca, byo), or one entry for a source
	// Keyorix does not hold (proxy). Empty keeps the per-listener TLS entries above
	// as the only record.
	Transport       []TransportInput
	Recovery        *RecoveryInput
	WebAuthnEnabled bool
	WebAuthnRPID    string
	// WebAuthnEnumerated is true when WebAuthnCredentials is the complete list of
	// stored credentials (possibly empty). False leaves the single generic asset.
	WebAuthnEnumerated  bool
	WebAuthnCredentials []WebAuthnCredentialInput
	OIDCIssuers         []string
	SAML                []SAMLInput
	Database            *DatabaseTLSInput
	Backup              *BackupInput
	// SecretExport lists the CLI's encrypted secret export (secretExportAsset).
	// The server sets it always: the export is a client feature it cannot see.
	SecretExport bool
}

// SAMLInput is one SAML provider's IdP metadata (public: entity, endpoints and
// signing certificates). MetadataErr is set instead when it could not be read.
type SAMLInput struct {
	Name        string
	Metadata    []byte
	MetadataErr string
}

// DatabaseTLSInput is the PostgreSQL connection's TLS material, as locations only.
type DatabaseTLSInput struct {
	SSLMode string
	// RootCertFile is the CA bundle file; RootCertSystem means the OS trust store
	// (nothing to read).
	RootCertFile   string
	RootCertSystem bool
	// ClientCertFile / ClientKeyFile come from the DSN's sslcert / sslkey. The key
	// is recorded as a location only and never opened.
	ClientCertFile string
	ClientKeyFile  string
}

// BackupInput describes what protects a backup archive.
type BackupInput struct {
	// EncryptionEnabled is storage.encryption.enabled: when off, the archive's
	// secret values are plaintext.
	EncryptionEnabled bool
	// ShamirShareFiles is how many Shamir KEK share files (shamir_share_files of
	// the primary key provider and its fallbacks) `admin backup` writes into the
	// archive. They are plaintext shares: with threshold-many of them the KEK can
	// be rebuilt from the archive alone.
	ShamirShareFiles int
}

// maxCABundleCerts bounds how many CA certificates one bundle file contributes; a
// larger bundle is cut with a warning.
const maxCABundleCerts = 16

// TLSInput is one TLS listener's certificate configuration.
type TLSInput struct {
	Name     string // "http", "grpc"
	CertFile string
	KeyFile  string // recorded as a location only; never opened
	AutoCert bool
}

// TransportInput is the server's own certificate as its certificate source holds it
// (server.certificates.source). It carries the parsed public certificate only.
type TransportInput struct {
	Source string // "private-ca", "byo" or "proxy"
	// Listener is the listener that serves it ("HTTP" or "gRPC"); empty for proxy.
	Listener string
	// Name is the served name this entry describes, set when the listener serves
	// a certificate per name (acme with several names); empty otherwise.
	Name string
	// Storage says where the certificate and its key live, as locations only.
	Storage string
	// Leaf is the served certificate; nil with Err set when it could not be read,
	// and nil with no Err for proxy, where TLS ends outside Keyorix.
	Leaf *CertInfo
	Err  string
}

// RecoveryInput is the admin recovery key's stored metadata (never the key or its hash).
type RecoveryInput struct {
	KeyVersion int
	CreatedAt  time.Time
	RotatedAt  *time.Time
}

// Build assembles and scores the inventory. An invalid policy falls back to the
// defaults and says so in Warnings.
func Build(in Inputs, p Policy, now time.Time) Inventory {
	inv := Inventory{GeneratedAt: now.UTC(), Warnings: []string{}, Notes: []string{}}
	if err := p.Validate(); err != nil {
		inv.Warnings = append(inv.Warnings, fmt.Sprintf("invalid quantum-risk policy (%v): defaults used", err))
		p = DefaultPolicy()
	}
	inv.Policy = p

	var assets []Asset
	if in.EncryptionEnabled {
		assets = append(assets, kekAsset(in), dekAsset(in))
		assets = append(assets, derivedKeyAssets()...)
	} else {
		inv.Warnings = append(inv.Warnings,
			"encryption is disabled: secrets are stored as plaintext, so there is no KEK, DEK or derived signing key to inventory")
	}
	if in.Recovery != nil {
		assets = append(assets, recoveryAsset(in.Recovery))
	}
	for _, t := range in.TLS {
		a, warn := tlsAsset(t)
		assets = append(assets, a)
		if warn != "" {
			inv.Warnings = append(inv.Warnings, warn)
		}
	}
	for _, t := range in.Transport {
		a, warn, note := transportAsset(t)
		if a != nil {
			assets = append(assets, *a)
		}
		if warn != "" {
			inv.Warnings = append(inv.Warnings, warn)
		}
		if note != "" {
			inv.Notes = append(inv.Notes, note)
		}
	}
	switch {
	case in.WebAuthnEnabled && in.WebAuthnEnumerated:
		wa, warns := webAuthnCredentialAssets(in.WebAuthnRPID, in.WebAuthnCredentials)
		assets = append(assets, wa...)
		inv.Warnings = append(inv.Warnings, warns...)
		if len(in.WebAuthnCredentials) == 0 {
			inv.Notes = append(inv.Notes, "WebAuthn is enabled but no passkey is registered.")
		}
	case in.WebAuthnEnabled:
		assets = append(assets, webAuthnAsset(in.WebAuthnRPID))
	}
	for i, iss := range in.OIDCIssuers {
		assets = append(assets, oidcAsset(i, iss))
	}
	for _, sp := range in.SAML {
		sa, warns := samlAssets(sp)
		assets = append(assets, sa...)
		inv.Warnings = append(inv.Warnings, warns...)
	}
	switch {
	case in.Database != nil && in.Database.SSLMode == "disable":
		// No TLS on the connection: configured certificates are not in use.
		inv.Notes = append(inv.Notes, "The database connection runs with sslmode=disable, so it uses no TLS: "+
			"database TLS certificates named in the configuration are not in use and are not inventoried.")
	case in.Database != nil:
		da, warns := databaseTLSAssets(*in.Database)
		assets = append(assets, da...)
		inv.Warnings = append(inv.Warnings, warns...)
	}
	if in.Backup != nil {
		assets = append(assets, backupAsset(*in.Backup))
		switch {
		case !in.Backup.EncryptionEnabled:
			inv.Warnings = append(inv.Warnings,
				"encryption is disabled: backup archives carry secret values as plaintext (the archive container is never encrypted either way)")
		case in.Backup.ShamirShareFiles > 0:
			inv.Warnings = append(inv.Warnings, fmt.Sprintf(
				"backup archives carry %d Shamir KEK share file(s) as plaintext: with threshold-many of them the KEK, and every secret value, "+
					"can be recovered from the archive alone. Protect backups like the KEK itself, or supply the shares through shamir_share_env, which is not backed up",
				in.Backup.ShamirShareFiles))
		}
	}
	if in.SecretExport {
		assets = append(assets, secretExportAsset())
	}
	inv.Notes = append(inv.Notes,
		"Keyorix signs no JWTs of its own: sessions are opaque tokens stored hashed. JWT keys listed are external issuers' verification keys.")

	inv.Warnings = append(inv.Warnings, uniqueAssetIDs(assets)...)
	for i := range assets {
		assets[i].Risk = p.Assess(assets[i], now)
	}
	sort.SliceStable(assets, func(i, j int) bool {
		if assets[i].Risk.Score != assets[j].Risk.Score {
			return assets[i].Risk.Score > assets[j].Risk.Score
		}
		return assets[i].ID < assets[j].ID
	})
	inv.Assets = assets
	for _, a := range assets {
		inv.Summary.Total++
		switch a.Risk.Level {
		case LevelHigh:
			inv.Summary.High++
		case LevelMedium:
			inv.Summary.Medium++
		default:
			inv.Summary.Low++
		}
		if a.Risk.QuantumVulnerable {
			inv.Summary.QuantumVulnerable++
		}
	}
	return inv
}

func kekAsset(in Inputs) Asset {
	a := Asset{ID: "kek", Name: "Key encryption key (KEK)", Class: ClassKEK,
		Primitive: "ae", Algorithm: "AES-256-GCM", KeySizeBits: 256}
	ref := in.KeyProviderRef
	switch in.KeyProvider {
	case "", "password":
		a.Primitive, a.Algorithm = "kdf", "PBKDF2-HMAC-SHA256"
		a.Storage = "not stored: derived at start-up from the master passphrase and an on-disk salt"
	case "file":
		a.Storage = "file: " + ref
	case "env":
		a.Storage = "environment variable " + ref
	case "exec":
		a.Storage = "output of resolver command " + ref
	case "shamir":
		a.Storage = "Shamir K-of-N shares (files/environment), reconstructed in memory only"
	case "tpm":
		a.Storage = "TPM 2.0 sealed blob (device " + ref + ")"
	case "aws-kms", "gcp-kms":
		a.Storage = "KMS-wrapped blob on disk; wrapping key " + ref
		a.Notes = "assumes a symmetric (AES-256) KMS key"
	case "azure-kms":
		a.Primitive, a.Algorithm = "pke", "RSA-OAEP-256"
		a.KeySizeBits, a.Asymmetric = 0, true
		a.Storage = "KMS-wrapped blob on disk; wrapping key " + ref
		a.Notes = "the KEK is wrapped with an RSA Key Vault key (size set in Key Vault, not visible here): a stored wrapped KEK is exposed to harvest-now-decrypt-later"
	default:
		a.Algorithm, a.KeySizeBits = "unknown", 0
		a.Storage = "unrecognised key provider " + in.KeyProvider
	}
	if len(in.FallbackProviders) > 0 {
		a.Notes = strings.TrimSpace(a.Notes + " fallback providers: " + strings.Join(in.FallbackProviders, ", "))
	}
	return a
}

func dekAsset(in Inputs) Asset {
	path := in.DEKPath
	if path == "" {
		path = "dek.key"
	}
	a := Asset{ID: "dek", Name: "Data encryption key (DEK)", Class: ClassDEK,
		Primitive: "ae", Algorithm: "AES-256-GCM", KeySizeBits: 256, CreatedAt: in.DEKCreatedAt,
		Storage: "file " + path + ", wrapped with AES-256-GCM under the KEK"}
	switch {
	case in.DEKCreatedAt == nil:
	case in.DEKCreatedAtEstimated:
		a.CreatedAtEstimated = true
		a.Notes = "created_at is estimated: the key file's last-modified time (creation, last rotation or KEK rewrap)"
	default:
		a.Notes = "created_at is recorded in the database: the time this DEK became the database's DEK (epoch seeded, or the rotation that made it current)"
	}
	return a
}

// derivedKeyAssets are the three HMAC keys HKDF-derived from the KEK. They exist
// in memory only.
func derivedKeyAssets() []Asset {
	mk := func(id, name string, c Class, use string) Asset {
		return Asset{ID: id, Name: name, Class: c, Primitive: "mac", Algorithm: "HMAC-SHA256", KeySizeBits: 256,
			Storage: "memory only: HKDF-SHA256 derived from the KEK, never persisted",
			Notes:   use}
	}
	return []Asset{
		mk("audit-checkpoint-hmac", "Audit checkpoint HMAC key", ClassAuditHMACKey, "signs audit-chain checkpoints (ADR-029)"),
		mk("evidence-hmac", "Compliance evidence signing key", ClassSigningKey, "signs exported compliance evidence packs"),
		mk("backup-manifest-hmac", "Backup manifest signing key", ClassSigningKey, "signs backup manifests"),
	}
}

func recoveryAsset(r *RecoveryInput) Asset {
	created := r.CreatedAt.UTC()
	a := Asset{ID: "recovery-key", Name: "Admin recovery key verifier", Class: ClassRecoveryKey,
		Primitive: "hash", Algorithm: "SHA-256", KeySizeBits: 260, CreatedAt: &created,
		Storage: "database: SHA-256 verifier only; the 260-bit key is shown once and held offline by the operator",
		Notes:   fmt.Sprintf("key version %d", r.KeyVersion)}
	if r.RotatedAt != nil {
		a.Notes += ", rotated " + r.RotatedAt.UTC().Format("2006-01-02")
	}
	return a
}

func tlsAsset(t TLSInput) (Asset, string) {
	name := t.Name
	if name == "" {
		name = "tls"
	}
	a := Asset{ID: "tls." + name, Name: "TLS certificate (" + name + ")", Class: ClassTLSCertificate,
		Primitive: "signature", Asymmetric: true}
	if t.AutoCert {
		a.Algorithm, a.KeySizeBits = "ECDSA-P256", 256
		a.AssumedLifetimeDays = 90
		a.Storage = "ACME (autocert) cache; certificate and key issued and renewed automatically"
		a.Notes = "algorithm is autocert's default; the issued certificate is not read"
		return a, ""
	}
	a.Storage = "certificate " + t.CertFile + "; private key " + t.KeyFile
	info, err := LoadCertificateInfo(t.CertFile)
	if err != nil {
		a.Algorithm = "unknown"
		a.Asymmetric = false // unclassifiable: scored by the fail-closed rule
		a.Notes = "certificate could not be read: " + err.Error()
		return a, fmt.Sprintf("TLS certificate %q could not be inspected: %v", name, err)
	}
	a.Algorithm, a.KeySizeBits = info.KeyAlgorithm, info.KeySizeBits
	nb, na := info.NotBefore, info.NotAfter
	a.CreatedAt, a.ExpiresAt = &nb, &na
	a.Certificate = &info
	a.Notes = signedWithNote(info.SignatureAlgorithm)
	return a, ""
}

// transportAsset inventories the live server certificate: its algorithm, key size
// and not-after come from the certificate the listeners serve, not from a file the
// configuration names. Only public certificate data is used; the key is never a
// field of the input.
func transportAsset(t TransportInput) (*Asset, string, string) {
	if t.Source == "proxy" {
		return nil, "", "TLS ends at the proxy (server.certificates.source: proxy): Keyorix holds no transport certificate, so none is inventoried."
	}
	id, name, of := "tls.transport."+strings.ToLower(t.Listener), "Server transport certificate ("+t.Source+", "+t.Listener+" listener)", "of the "+t.Listener+" listener"
	if t.Name != "" {
		id, name, of = id+"."+t.Name, "Server transport certificate for "+t.Name+" ("+t.Source+", "+t.Listener+" listener)", "for "+t.Name+" on the "+t.Listener+" listener"
	}
	a := Asset{ID: id, Name: name, Class: ClassTLSCertificate, Primitive: "signature", Asymmetric: true, Storage: t.Storage}
	if t.Leaf == nil {
		a.Algorithm = "unknown"
		a.Asymmetric = false // unclassifiable: scored by the fail-closed rule
		a.Notes = "certificate could not be read: " + t.Err
		return &a, "the server transport certificate " + of + " could not be inspected: " + t.Err, ""
	}
	a.Algorithm, a.KeySizeBits = t.Leaf.KeyAlgorithm, t.Leaf.KeySizeBits
	nb, na := t.Leaf.NotBefore, t.Leaf.NotAfter
	a.CreatedAt, a.ExpiresAt = &nb, &na
	a.Certificate = t.Leaf
	a.Notes = signedWithNote(t.Leaf.SignatureAlgorithm) + "; read from the live certificate source"
	return &a, "", ""
}

func webAuthnAsset(rpID string) Asset {
	return Asset{ID: "webauthn-passkeys", Name: "WebAuthn passkey public keys", Class: ClassWebAuthn,
		Primitive: "signature", Algorithm: "COSE ES256/RS256/EdDSA (per credential)", Asymmetric: true,
		Storage: "database: each credential's public key and signature counter",
		Notes: "relying party " + rpID + "; private keys stay on the authenticator. " +
			"Per-credential algorithms are not enumerated yet; all accepted COSE algorithms are classical."}
}

func oidcAsset(i int, issuer string) Asset {
	return Asset{ID: fmt.Sprintf("oidc-jwks.%d", i), Name: "OIDC issuer JWT verification keys", Class: ClassJWTKey,
		Primitive: "signature", Algorithm: "RS256/ES256/PS256 family (JWKS)", Asymmetric: true,
		AssumedLifetimeDays: 365,
		Storage:             "fetched from the issuer's JWKS endpoint " + issuer + " (public keys only)",
		Notes:               "verification only; the issuer holds the private keys and controls the migration"}
}

// certAsset is the shared shape of a certificate-backed asset.
func certAsset(id, name string, class Class, ci CertInfo) Asset {
	nb, na := ci.NotBefore, ci.NotAfter
	return Asset{ID: id, Name: name, Class: class, Primitive: "signature", Asymmetric: true,
		Algorithm: ci.KeyAlgorithm, KeySizeBits: ci.KeySizeBits, CreatedAt: &nb, ExpiresAt: &na,
		Certificate: &ci, Notes: signedWithNote(ci.SignatureAlgorithm)}
}

// unreadableCertAsset records a certificate that could not be inspected. It is
// scored by the fail-closed rule for an unclassifiable algorithm.
func unreadableCertAsset(id, name string, class Class, storage string, err error) Asset {
	return Asset{ID: id, Name: name, Class: class, Primitive: "signature", Algorithm: "unknown",
		Storage: storage, Notes: "certificate could not be read: " + err.Error()}
}

// samlAssets inventories the IdP signing certificates Keyorix trusts for one
// SAML provider (see SAMLSigningCertificates for which ones), and warns when the
// cap cut some. Keyorix holds no SAML signing key of its own.
func samlAssets(sp SAMLInput) ([]Asset, []string) {
	id := "saml." + sp.Name
	name := "SAML IdP signing certificate (" + sp.Name + ")"
	storage := "IdP metadata of SSO provider " + sp.Name + " (public certificate only)"
	var cause error
	if sp.MetadataErr != "" {
		cause = errors.New(sp.MetadataErr)
	}
	var infos []CertInfo
	var more bool
	if cause == nil {
		infos, more, cause = SAMLSigningCertificates(sp.Metadata)
	}
	if cause != nil {
		return []Asset{unreadableCertAsset(id, name, ClassSAMLCertificate, storage, cause)},
			[]string{fmt.Sprintf("SAML provider %q signing certificates could not be inspected: %v", sp.Name, cause)}
	}
	var warns []string
	if more {
		warns = append(warns, fmt.Sprintf("SAML provider %q trusts more than %d IdP signing certificates; only the first %d are inventoried",
			sp.Name, maxSAMLMetadataCerts, maxSAMLMetadataCerts))
	}
	assets := make([]Asset, 0, len(infos))
	for i, ci := range infos {
		a := certAsset(fmt.Sprintf("%s.%d", id, i), name, ClassSAMLCertificate, ci)
		a.Storage = storage
		a.Notes += "; verification only, the IdP holds the private key and controls the migration"
		assets = append(assets, a)
	}
	return assets, warns
}

// databaseTLSAssets inventories the PostgreSQL client certificate and the CA
// bundle that verifies the server.
func databaseTLSAssets(d DatabaseTLSInput) ([]Asset, []string) {
	var assets []Asset
	var warns []string
	if d.ClientCertFile != "" {
		storage := "certificate " + d.ClientCertFile
		if d.ClientKeyFile != "" {
			storage += "; private key " + d.ClientKeyFile
		}
		const id, name = "database-tls.client", "Database TLS client certificate"
		infos, err := LoadCertificates(d.ClientCertFile, 1)
		if err != nil {
			assets = append(assets, unreadableCertAsset(id, name, ClassDatabaseTLSCert, storage, err))
			warns = append(warns, fmt.Sprintf("database TLS client certificate could not be inspected: %v", err))
		} else {
			a := certAsset(id, name, ClassDatabaseTLSCert, infos[0])
			a.Storage = storage
			assets = append(assets, a)
		}
	}
	switch {
	case d.RootCertSystem:
		// the OS trust store is not a file Keyorix can read
	case d.RootCertFile != "":
		const name = "Database TLS CA certificate"
		storage := "CA bundle " + d.RootCertFile
		// One past the cap tells a bundle that was cut from one that fits.
		infos, err := LoadCertificates(d.RootCertFile, maxCABundleCerts+1)
		if err != nil {
			assets = append(assets, unreadableCertAsset("database-tls.ca.0", name, ClassDatabaseTLSCert, storage, err))
			warns = append(warns, fmt.Sprintf("database TLS CA certificate could not be inspected: %v", err))
			break
		}
		if len(infos) > maxCABundleCerts {
			infos = infos[:maxCABundleCerts]
			warns = append(warns, fmt.Sprintf("database TLS CA bundle %s holds more than %d certificates; only the first %d are inventoried",
				d.RootCertFile, maxCABundleCerts, maxCABundleCerts))
		}
		for i, ci := range infos {
			a := certAsset(fmt.Sprintf("database-tls.ca.%d", i), name, ClassDatabaseTLSCert, ci)
			a.Storage = storage
			assets = append(assets, a)
		}
	}
	return assets, warns
}

// backupAsset describes the protection of a backup archive. The archive is a
// tar+gzip container that is not encrypted as a whole: secret values travel as
// the AES-256-GCM ciphertext already stored, the DEK travels wrapped under the
// KEK, and the manifest is HMAC-signed (see the backup-manifest-hmac asset).
func backupAsset(b BackupInput) Asset {
	a := Asset{ID: "backup-archive", Name: "Backup archive encryption", Class: ClassBackupEncryption,
		Primitive: "ae", Algorithm: "AES-256-GCM", KeySizeBits: 256,
		Storage: "backup archive (tar+gzip): secret values as stored ciphertext, DEK wrapped under the KEK, no archive-level encryption",
		Notes: "confidentiality rests on the KEK, which is not in the archive (a TPM/KMS-wrapped KEK blob may be, and opens only with that TPM/KMS); " +
			"the manifest is HMAC-signed"}
	switch {
	case !b.EncryptionEnabled:
		a.Algorithm, a.KeySizeBits, a.Primitive = "none", 0, "unknown"
		a.Notes = "encryption is disabled, so the archive carries secret values as plaintext"
	case b.ShamirShareFiles > 0:
		// Fail closed: whether the archive holds threshold-many shares is not
		// known here, and if it does the stored ciphertext protects nothing.
		a.Algorithm, a.KeySizeBits, a.Primitive = "unknown", 0, "unknown"
		a.Notes = fmt.Sprintf("the archive also carries %d plaintext Shamir KEK share file(s); with threshold-many of them the KEK can be "+
			"rebuilt from the archive alone, so its encryption cannot be credited", b.ShamirShareFiles)
	}
	return a
}

// secretExportAsset is the encrypted secret export the CLI writes (keyorix
// secret export --format encrypted-json, or --encrypt-for). The server always
// lists it: any user who can read secrets can write such a file, and the server
// cannot know whether one exists. Each file's AES-256-GCM key is wrapped to the
// recipient's RSA public key (at least 2048 bits, enforced by the CLI), so a
// copied file is open to harvest now, decrypt later. A hybrid post-quantum
// recipient is planned (ADR-143, R14).
func secretExportAsset() Asset {
	return Asset{ID: "secret-export", Name: "Encrypted secret export (CLI)", Class: ClassExportEncryption,
		Primitive: "pke", Algorithm: "RSA-OAEP-256", KeySizeBits: 2048, Asymmetric: true,
		Storage: "files written by keyorix secret export --format encrypted-json, wherever the user keeps them; not tracked by the server",
		Notes: "format keyorix-encrypted-export-v1 (RSA-OAEP-SHA256+AES-256-GCM): the per-file AES-256-GCM key is wrapped to the recipient's " +
			"RSA public key (2048 bits is the minimum the CLI accepts; larger keys score the same). A copied file can be stored now and opened " +
			"once RSA falls (harvest now, decrypt later); a hybrid post-quantum recipient is planned (ADR-143)"}
}

// uniqueAssetIDs renames repeated asset IDs in place (a configuration may repeat
// a TLS or SAML name) by appending ".2", ".3", ... and returns one warning per
// rename. The CBOM uses the ID as the bom-ref and refuses duplicates (#5676).
// IDs are compared as the JSON document will carry them (refKey), so two names
// that differ only in invalid UTF-8 bytes count as the same ID.
func uniqueAssetIDs(assets []Asset) []string {
	taken := make(map[string]bool, len(assets))
	for _, a := range assets {
		taken[refKey(a.ID)] = true
	}
	var warns []string
	seen := make(map[string]bool, len(assets))
	for i := range assets {
		id := assets[i].ID
		if !seen[refKey(id)] {
			seen[refKey(id)] = true
			continue
		}
		n := 2
		for taken[refKey(fmt.Sprintf("%s.%d", id, n))] {
			n++
		}
		nid := fmt.Sprintf("%s.%d", id, n)
		taken[refKey(nid)], seen[refKey(nid)] = true, true
		assets[i].ID = nid
		warns = append(warns, fmt.Sprintf("duplicate asset id %q (%s): renamed to %q", id, assets[i].Name, nid))
	}
	return warns
}

// refKey is the identity of s once it is encoded into the JSON document: every
// invalid UTF-8 byte becomes U+FFFD, so strings that differ only in such bytes
// share one bom-ref.
func refKey(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for _, r := range s { // ranging over a string yields U+FFFD per invalid byte
		b.WriteRune(r)
	}
	return b.String()
}
