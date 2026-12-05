package models

import "time"

// ACMECacheEntry is one entry of the server's ACME certificate cache (ADR-126
// 2.6, source acme): autocert's account key, a domain's certificate and key,
// or a challenge token, under autocert's own cache name. The database is the
// cache so every replica serves the one certificate obtained for a domain
// instead of each hitting the CA's rate limits.
//
// DataEnc is autocert's PEM data (private key first) sealed under the DEK,
// AAD-bound to the directory and the name (encryption.ACMECacheAAD), so an
// entry copied to another name or directory does not open. The rows are
// scoped per ACME directory: switching from a staging directory to a
// production one never serves the staging certificate.
type ACMECacheEntry struct {
	// DirectoryID is the hex SHA-256 of the ACME directory URL.
	DirectoryID string `gorm:"primaryKey;size:64" json:"directory_id"`
	// Name is autocert's cache key: "acme_account+key", "<domain>",
	// "<domain>+rsa", "<domain>+token" or "<token>+http-01"; or a lease,
	// "keyorix-lease+<hex SHA-256 of the entry's name>".
	Name string `gorm:"primaryKey;size:255" json:"name"`
	// DirectoryHost is the directory URL's host, for `admin tls status`.
	DirectoryHost string `gorm:"size:255;not null" json:"directory_host"`
	DataEnc       []byte `gorm:"not null" json:"-"`
	// NotBefore and NotAfter are the certificate's validity for a certificate
	// entry (public, for `admin tls status` without the DEK: the renewal
	// window is a third of the lifetime); nil for the others. A lease row
	// keeps its expiry in NotAfter.
	NotBefore *time.Time `json:"not_before,omitempty"`
	NotAfter  *time.Time `json:"not_after,omitempty"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// TableName pins the table name (gorm would pluralise it).
func (ACMECacheEntry) TableName() string { return "acme_cache" }
