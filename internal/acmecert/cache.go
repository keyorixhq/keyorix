package acmecert

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/acme/autocert"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Sealer encrypts cache entries under the server's DEK with an AAD
// (privateca.ServiceSealer is the production one).
type Sealer interface {
	Seal(plaintext, aad []byte) ([]byte, error)
	Open(sealed, aad []byte) ([]byte, error)
}

// leaseSuffix names the lease row of a cache entry. autocert's own names end
// in "+key", "+rsa", "+token" or "+http-01", or are a bare domain, so a lease
// never collides with an entry.
const leaseSuffix = "+keyorix-lease"

// Default lease timing. The lease outlives autocert's 5-minute issuance
// budget (GetCertificate) so a replica still ordering is not overtaken.
const (
	defaultLeaseTTL  = 6 * time.Minute
	defaultLeasePoll = time.Second
)

type entryKind int

const (
	kindCertificate entryKind = iota // "<domain>" or "<domain>+rsa"
	kindAccount                      // "acme_account+key"
	kindToken                        // TLS-ALPN-01 "<domain>+token", HTTP-01 "<token>+http-01"
	kindLease                        // ours
)

func kindOf(name string) entryKind {
	switch {
	case strings.HasSuffix(name, leaseSuffix):
		return kindLease
	case name == "acme_account+key" || name == "acme_account.key":
		return kindAccount
	case strings.HasSuffix(name, "+token") || strings.HasSuffix(name, "+http-01"):
		return kindToken
	}
	return kindCertificate
}

// DirectoryID is the acme_cache key of an ACME directory URL.
func DirectoryID(directoryURL string) string {
	s := sha256.Sum256([]byte(directoryURL))
	return hex.EncodeToString(s[:])
}

// Cache is the database-backed autocert.Cache of source acme (ADR-126 2.6):
// one acme_cache row per entry, the PEM data sealed under the DEK with an AAD
// bound to the directory and the name, shared by every replica.
//
// Replicas coordinate through a lease row per entry: a replica that misses
// the account key or a certificate, or finds a certificate due for renewal,
// takes the lease and orders; the others wait for the entry it writes instead
// of ordering their own, so a domain gets one certificate and one account,
// not one per replica (the CA's rate limits, single-use binding keys).
//
// Before a certificate entry is written, OnObtained runs (the audit record);
// when it fails, nothing is written and Put fails, which keeps autocert on the
// certificate it had (ADR-126 2.14: a failed renewal keeps the cached one).
type Cache struct {
	DB            *gorm.DB
	Sealer        Sealer
	DirectoryID   string
	DirectoryHost string
	// RenewBefore is the renewal window autocert uses; a certificate inside it
	// is renewed by one replica at a time.
	RenewBefore time.Duration
	// OnObtained runs before a certificate entry is written. An error aborts
	// the write.
	OnObtained func(ctx context.Context, leaf *x509.Certificate) error
	// OnLoaded runs for every certificate entry read back.
	OnLoaded func(leaf *x509.Certificate)

	leaseTTL, leasePoll time.Duration
	now                 func() time.Time
	holder              []byte
}

var _ autocert.Cache = (*Cache)(nil)

func (c *Cache) init() {
	if c.holder == nil {
		c.holder = make([]byte, 16)
		_, _ = rand.Read(c.holder)
	}
	if c.leaseTTL == 0 {
		c.leaseTTL = defaultLeaseTTL
	}
	if c.leasePoll == 0 {
		c.leasePoll = defaultLeasePoll
	}
	if c.now == nil {
		c.now = time.Now
	}
}

func (c *Cache) aad(name string) []byte { return encryption.ACMECacheAAD(c.DirectoryID, name) }

// load returns the decrypted entry and its row, or (nil, nil, nil).
func (c *Cache) load(ctx context.Context, name string) ([]byte, *models.ACMECacheEntry, error) {
	var rows []models.ACMECacheEntry
	if err := c.DB.WithContext(ctx).Where("directory_id = ? AND name = ?", c.DirectoryID, name).Limit(1).Find(&rows).Error; err != nil {
		return nil, nil, fmt.Errorf("acme cache: read %s: %w", name, err)
	}
	if len(rows) == 0 {
		return nil, nil, nil
	}
	data, err := c.Sealer.Open(rows[0].DataEnc, c.aad(name))
	if err != nil {
		// Not a cache miss: a miss would make autocert order again over an
		// entry that is there but does not open (another DEK, or tampered).
		return nil, nil, fmt.Errorf("acme cache: entry %s does not decrypt with this server's key: %w", name, err)
	}
	return data, &rows[0], nil
}

// Get implements autocert.Cache.
func (c *Cache) Get(ctx context.Context, name string) ([]byte, error) {
	c.init()
	kind := kindOf(name)
	data, row, err := c.load(ctx, name)
	if err != nil {
		return nil, err
	}
	switch {
	case kind == kindToken || kind == kindLease:
		if data == nil {
			return nil, autocert.ErrCacheMiss
		}
		return data, nil
	case data == nil:
		// Account key or certificate missing: one replica orders it.
		return c.awaitOrLease(ctx, name, nil)
	case kind == kindCertificate:
		leaf, err := leafOf(data)
		if err != nil {
			return nil, fmt.Errorf("acme cache: entry %s: %w", name, err)
		}
		if c.OnLoaded != nil {
			c.OnLoaded(leaf)
		}
		if c.RenewBefore > 0 && !c.now().Before(leaf.NotAfter.Add(-c.RenewBefore)) {
			// Due for renewal: one replica renews, the others wait for its
			// certificate (autocert's renewal reads the cache first).
			return c.awaitOrLease(ctx, name, row.NotAfter)
		}
	}
	return data, nil
}

// awaitOrLease takes the lease of name, or waits for the replica holding it.
// With the lease: ErrCacheMiss for a missing entry (the caller orders), or
// the current data of a certificate due for renewal (the caller renews).
// Without it: the entry the holder writes (newer than prev for a renewal),
// or the lease once the holder lets it expire.
func (c *Cache) awaitOrLease(ctx context.Context, name string, prev *time.Time) ([]byte, error) {
	for {
		got, err := c.tryLease(ctx, name)
		if err != nil {
			return nil, err
		}
		data, row, err := c.load(ctx, name)
		if err != nil {
			return nil, err
		}
		if got {
			if data != nil && (prev == nil || (row.NotAfter != nil && row.NotAfter.After(*prev))) {
				// Written (or renewed) by another replica between our read
				// and the lease: use it, nothing to order.
				c.releaseLease(ctx, name)
				return c.Get(ctx, name)
			}
			if data == nil {
				return nil, autocert.ErrCacheMiss
			}
			return data, nil
		}
		if data != nil && (prev == nil || (row.NotAfter != nil && row.NotAfter.After(*prev))) {
			if kindOf(name) == kindCertificate && c.OnLoaded != nil {
				if leaf, err := leafOf(data); err == nil {
					c.OnLoaded(leaf)
				}
			}
			return data, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(c.leasePoll):
		}
	}
}

// tryLease inserts the lease row for name unless one exists (INSERT ... ON
// CONFLICT DO NOTHING, then read back: never a caught constraint violation),
// takes over an expired one, and reports whether this cache holds it.
func (c *Cache) tryLease(ctx context.Context, name string) (bool, error) {
	ln := name + leaseSuffix
	for range 3 {
		sealed, err := c.Sealer.Seal(c.holder, c.aad(ln))
		if err != nil {
			return false, fmt.Errorf("acme cache: seal lease: %w", err)
		}
		exp := c.now().Add(c.leaseTTL).UTC()
		row := models.ACMECacheEntry{DirectoryID: c.DirectoryID, Name: ln, DirectoryHost: c.DirectoryHost, DataEnc: sealed, NotAfter: &exp, UpdatedAt: c.now().UTC()}
		if err := c.DB.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
			return false, fmt.Errorf("acme cache: lease %s: %w", name, err)
		}
		var cur []models.ACMECacheEntry
		if err := c.DB.WithContext(ctx).Where("directory_id = ? AND name = ?", c.DirectoryID, ln).Limit(1).Find(&cur).Error; err != nil {
			return false, fmt.Errorf("acme cache: lease %s: %w", name, err)
		}
		if len(cur) == 0 {
			continue // released between the insert and the read: try again
		}
		holder, err := c.Sealer.Open(cur[0].DataEnc, c.aad(ln))
		if err == nil && subtle.ConstantTimeCompare(holder, c.holder) == 1 {
			return true, nil
		}
		if cur[0].NotAfter != nil && c.now().After(*cur[0].NotAfter) {
			// Expired (the holder died or gave up): remove exactly that row
			// (matched by its sealed bytes, which are unique per write), then
			// compete again.
			if err := c.DB.WithContext(ctx).Where("directory_id = ? AND name = ? AND data_enc = ?", c.DirectoryID, ln, cur[0].DataEnc).
				Delete(&models.ACMECacheEntry{}).Error; err != nil {
				return false, fmt.Errorf("acme cache: lease %s: %w", name, err)
			}
			continue
		}
		return false, nil
	}
	return false, nil
}

// releaseLease removes this cache's lease of name, if it holds it.
func (c *Cache) releaseLease(ctx context.Context, name string) {
	ln := name + leaseSuffix
	var cur []models.ACMECacheEntry
	if err := c.DB.WithContext(ctx).Where("directory_id = ? AND name = ?", c.DirectoryID, ln).Limit(1).Find(&cur).Error; err != nil || len(cur) == 0 {
		return
	}
	if holder, err := c.Sealer.Open(cur[0].DataEnc, c.aad(ln)); err != nil || subtle.ConstantTimeCompare(holder, c.holder) != 1 {
		return
	}
	_ = c.DB.WithContext(ctx).Where("directory_id = ? AND name = ? AND data_enc = ?", c.DirectoryID, ln, cur[0].DataEnc).
		Delete(&models.ACMECacheEntry{}).Error
}

// ReleaseLeases drops every lease this cache holds: after a failed order, so
// another replica can try at once instead of after the lease expires.
func (c *Cache) ReleaseLeases(ctx context.Context) {
	c.init()
	var rows []models.ACMECacheEntry
	if err := c.DB.WithContext(ctx).Where("directory_id = ? AND name LIKE ?", c.DirectoryID, "%"+leaseSuffix).Find(&rows).Error; err != nil {
		return
	}
	for _, r := range rows {
		c.releaseLease(ctx, strings.TrimSuffix(r.Name, leaseSuffix))
	}
}

// Put implements autocert.Cache. A certificate entry is written only after
// OnObtained (the audit record) succeeded.
func (c *Cache) Put(ctx context.Context, name string, data []byte) error {
	c.init()
	kind := kindOf(name)
	if kind == kindLease {
		return fmt.Errorf("acme cache: %q is a reserved name", name)
	}
	var notAfter *time.Time
	if kind == kindCertificate {
		leaf, err := leafOf(data)
		if err != nil {
			return fmt.Errorf("acme cache: entry %s: %w", name, err)
		}
		if c.OnObtained != nil {
			if err := c.OnObtained(ctx, leaf); err != nil {
				return err
			}
		}
		na := leaf.NotAfter.UTC()
		notAfter = &na
	}
	sealed, err := c.Sealer.Seal(data, c.aad(name))
	if err != nil {
		return fmt.Errorf("acme cache: seal %s: %w", name, err)
	}
	row := models.ACMECacheEntry{DirectoryID: c.DirectoryID, Name: name, DirectoryHost: c.DirectoryHost, DataEnc: sealed, NotAfter: notAfter, UpdatedAt: c.now().UTC()}
	if err := c.DB.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "directory_id"}, {Name: "name"}},
		DoUpdates: clause.AssignmentColumns([]string{"directory_host", "data_enc", "not_after", "updated_at"}),
	}).Create(&row).Error; err != nil {
		return fmt.Errorf("acme cache: write %s: %w", name, err)
	}
	if kind != kindToken {
		c.releaseLease(ctx, name)
	}
	return nil
}

// Delete implements autocert.Cache.
func (c *Cache) Delete(ctx context.Context, name string) error {
	if err := c.DB.WithContext(ctx).Where("directory_id = ? AND name = ?", c.DirectoryID, name).Delete(&models.ACMECacheEntry{}).Error; err != nil {
		return fmt.Errorf("acme cache: delete %s: %w", name, err)
	}
	return nil
}

// leafOf returns the first certificate of autocert's PEM entry (private key
// block first, then the chain).
func leafOf(data []byte) (*x509.Certificate, error) {
	rest := data
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("no certificate in the entry")
		}
		if b.Type == "CERTIFICATE" {
			return x509.ParseCertificate(b.Bytes)
		}
	}
}
