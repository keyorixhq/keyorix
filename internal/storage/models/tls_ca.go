package models

import "time"

// TLSCA is the server's own private CA (ADR-126 2.3, source private-ca): the
// public root and issuer certificates and the issuer key sealed under the DEK,
// AAD-bound to this row and its certificates (encryption.TLSCAIssuerKeyAAD).
// The root key is never stored: it was exported to the operator's removable
// media or discarded at creation. Leaf keys never leave process memory. One row
// per CA; ID "active" is the one in use.
type TLSCA struct {
	ID            string `gorm:"primaryKey;size:32" json:"id"`
	RootCertDER   []byte `gorm:"not null" json:"-"`
	IssuerCertDER []byte `gorm:"not null" json:"-"`
	// IssuerKeyEnc is the issuer's PKCS#8 key, encrypted (serialized envelope).
	IssuerKeyEnc []byte `gorm:"not null" json:"-"`
	// Names is the JSON array of names the CA's name constraints cover.
	Names             string `gorm:"not null" json:"names"`
	RootKeyMode       string `gorm:"size:16;not null" json:"root_key_mode"`
	RootKeyExportPath string `json:"root_key_export_path"`
	// CreatedAudited is true once the tls.ca_created audit record is committed.
	CreatedAudited bool      `gorm:"not null;default:false" json:"created_audited"`
	CreatedAt      time.Time `json:"created_at"`
}

// TableName pins the table name (gorm would pluralise it).
func (TLSCA) TableName() string { return "tls_ca" }
