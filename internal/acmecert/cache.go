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
	"net"
	"net/url"
	"strings"
	"sync"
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

// leasePrefix starts the name of a cache entry's lease row: leasePrefix and
// the hex SHA-256 of the entry's name, 78 characters for any entry (a 253-
// character domain plus "+rsa" would not fit the name column with a suffix).
// autocert's own names are a domain, "acme_account+key", or end in "+rsa",
// "+token" or "+http-01" after a domain or a base64url token, none of which
// contains "keyorix-lease+", so a lease never collides with an entry.
const leasePrefix = "keyorix-lease+"

func leaseName(name string) string {
	s := sha256.Sum256([]byte(name))
	return leasePrefix + hex.EncodeToString(s[:])
}

// maxRenewBefore caps the renewal window, as autocert does.
const maxRenewBefore = 30 * 24 * time.Hour

// renewThreshold is how long before its NotAfter a certificate is due for
// renewal: a third of its lifetime, at most 30 days. It is autocert's own
// threshold with Manager.RenewBefore left at 0 (domainRenewal.next) without
// the jitter autocert adds on top, so the cache treats a certificate as due
// no later than autocert does. A fixed 30 days made every certificate living
// less than that (step-ca issues 24-hour ones by default) due the moment it
// was issued: an issuance loop.
func renewThreshold(notBefore, notAfter time.Time) time.Duration {
	return min(notAfter.Sub(notBefore)/3, maxRenewBefore)
}

// renewalOverdue reports whether a renewal due renewThreshold before notAfter
// has had its first attempt and a retry (autocert retries every 30 to 60
// minutes) without success: overdueAfter past the due time, or half the
// threshold for a certificate too short-lived for that.
func renewalOverdue(notBefore, notAfter, now time.Time) bool {
	th := renewThreshold(notBefore, notAfter)
	return notAfter.Sub(now) < th-min(overdueAfter, th/2)
}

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
	case strings.HasPrefix(name, leasePrefix):
		return kindLease
	case name == "acme_account+key" || name == "acme_account.key":
		return kindAccount
	case strings.HasSuffix(name, "+token") || strings.HasSuffix(name, "+http-01"):
		return kindToken
	}
	return kindCertificate
}

// DirectoryID is the acme_cache key of an ACME directory URL, hashed in a
// normalised form (scheme and host in lower case, no default port), so
// spellings of one directory share its cache instead of each ordering an
// account and certificates of its own.
func DirectoryID(directoryURL string) string {
	s := sha256.Sum256([]byte(normaliseDirectoryURL(directoryURL)))
	return hex.EncodeToString(s[:])
}

func normaliseDirectoryURL(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	u.Host = host
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	}
	u.Fragment, u.RawFragment = "", ""
	return u.String()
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
// The handshake path never waits (ADR-126 2.14): autocert reads a
// certificate on the handshake path only while it has none in memory
// (Manager.cert, once per name and process, holding its global state lock
// for every name), and every later read of that name is its renewal
// goroutine (domainRenewal.do, no lock held). So the first read of a name
// that is due but still valid returns it at once, lease or not; a first read
// of a name that is missing or expired takes the lease once and, when
// another replica holds it, fails with errObtainingElsewhere at once (that
// handshake fails, autocert keeps no state, the next one reads again)
// instead of stalling every name's handshakes behind the lock. Only the
// renewal reads, and the account key (not read under that lock), wait for
// the holder.
//
// Before a certificate entry is written, OnObtained runs (the audit record);
// when it fails, nothing is written and Put fails, which keeps autocert on the
// certificate it had (ADR-126 2.14: a failed renewal keeps the cached one).
type Cache struct {
	DB            *gorm.DB
	Sealer        Sealer
	DirectoryID   string
	DirectoryHost string
	// OnObtained runs before a certificate entry is written. An error aborts
	// the write.
	OnObtained func(ctx context.Context, leaf *x509.Certificate) error
	// OnLoaded runs for every certificate entry read back.
	OnLoaded func(leaf *x509.Certificate)
	// Logf reports what the cache does not return to its caller; nil = drop.
	Logf func(format string, args ...any)

	leaseTTL, leasePoll time.Duration
	now                 func() time.Time
	holder              []byte

	mu sync.Mutex
	// held: certificate names autocert holds in memory (it read or wrote
	// them through this cache), so a later read is its renewal.
	held map[string]bool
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

func (c *Cache) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

// markHeld records that autocert holds a certificate for name.
func (c *Cache) markHeld(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held == nil {
		c.held = map[string]bool{}
	}
	c.held[name] = true
}

func (c *Cache) isHeld(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.held[name]
}

// errTokenUnavailable is what a failed challenge token read returns: autocert
// writes that error to the unauthenticated HTTP-01 client, so it never
// carries the database's text (logged instead).
var errTokenUnavailable = errors.New("acme: challenge token not available")

// errObtainingElsewhere is what a handshake-path read of a missing or expired
// certificate returns while another replica holds its lease: not
// ErrCacheMiss, so autocert neither orders nor keeps state for the name.
var errObtainingElsewhere = errors.New("acme: another replica is obtaining this certificate; retry shortly")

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
	data, err := c.get(ctx, name)
	if err == nil && kindOf(name) == kindCertificate {
		c.markHeld(name)
	}
	return data, err
}

func (c *Cache) get(ctx context.Context, name string) ([]byte, error) {
	kind := kindOf(name)
	data, row, err := c.load(ctx, name)
	if err != nil {
		if kind == kindToken {
			c.logf("ACME: challenge token %s could not be read: %v", name, err)
			return nil, errTokenUnavailable
		}
		return nil, err
	}
	switch {
	case kind == kindToken || kind == kindLease:
		if data == nil {
			return nil, autocert.ErrCacheMiss
		}
		return data, nil
	case data == nil && name == "acme_account.key":
		// autocert's fallback read of its legacy account key name, right after
		// a miss on "acme_account+key" whose lease covers the new key; a lease
		// here would never be released (nothing is written under this name).
		return nil, autocert.ErrCacheMiss
	case data == nil:
		// Account key or certificate missing: one replica orders it.
		return c.awaitOrLease(ctx, name, nil, kind != kindCertificate || c.isHeld(name))
	case kind == kindCertificate:
		leaf, err := leafOf(data)
		if err != nil {
			return nil, fmt.Errorf("acme cache: entry %s: %w", name, err)
		}
		if c.OnLoaded != nil {
			c.OnLoaded(leaf)
		}
		now := c.now()
		if !now.Before(leaf.NotAfter.Add(-renewThreshold(leaf.NotBefore, leaf.NotAfter))) {
			if now.Before(leaf.NotAfter) && !c.isHeld(name) {
				// Due but valid, read on the handshake path (see Cache): serve
				// it now; the renewal read that follows takes the lease.
				return data, nil
			}
			// Due for renewal (or expired): one replica renews, the others
			// wait for its certificate (autocert's renewal reads the cache
			// first); an expired one read on the handshake path does not wait.
			return c.awaitOrLease(ctx, name, row.NotAfter, c.isHeld(name))
		}
	}
	return data, nil
}

// awaitOrLease takes the lease of name, or waits for the replica holding it.
// With the lease: ErrCacheMiss for a missing entry (the caller orders), or
// the current data of a certificate due for renewal (the caller renews).
// Without it: the entry the holder writes (newer than prev for a renewal),
// or the lease once the holder lets it expire; with wait false (a read on
// autocert's handshake path, see Cache) errObtainingElsewhere at once instead,
// and ErrCacheMiss rather than an expired certificate with the lease.
func (c *Cache) awaitOrLease(ctx context.Context, name string, prev *time.Time, wait bool) ([]byte, error) {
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
				c.releaseLease(ctx, leaseName(name))
				return c.get(ctx, name)
			}
			if data == nil || !wait {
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
		if !wait {
			return nil, errObtainingElsewhere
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
	ln := leaseName(name)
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

// releaseLease removes the lease row ln, if this cache holds it.
func (c *Cache) releaseLease(ctx context.Context, ln string) {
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

// ReleaseLeasesOf drops the leases this cache holds for domain's two
// certificates (ECDSA and "+rsa"): after a failed order, so another replica
// can try at once instead of after the lease expires. A lease this replica
// holds for another domain (a renewal in progress) stays.
func (c *Cache) ReleaseLeasesOf(ctx context.Context, domain string) {
	c.init()
	c.releaseLease(ctx, leaseName(domain))
	c.releaseLease(ctx, leaseName(domain+"+rsa"))
}

// Put implements autocert.Cache. A certificate entry is written only after
// OnObtained (the audit record) succeeded. The entry's lease is released
// whether or not the write succeeds: after a failed one another replica can
// try at once instead of after the lease expires.
func (c *Cache) Put(ctx context.Context, name string, data []byte) error {
	c.init()
	kind := kindOf(name)
	if kind == kindLease {
		return fmt.Errorf("acme cache: %q is a reserved name", name)
	}
	if kind != kindToken {
		defer c.releaseLease(context.WithoutCancel(ctx), leaseName(name))
	}
	var notBefore, notAfter *time.Time
	if kind == kindCertificate {
		// autocert holds the certificate it is writing, stored or not.
		c.markHeld(name)
		leaf, err := leafOf(data)
		if err != nil {
			return fmt.Errorf("acme cache: entry %s: %w", name, err)
		}
		if c.OnObtained != nil {
			if err := c.OnObtained(ctx, leaf); err != nil {
				return err
			}
		}
		nb, na := leaf.NotBefore.UTC(), leaf.NotAfter.UTC()
		notBefore, notAfter = &nb, &na
	}
	sealed, err := c.Sealer.Seal(data, c.aad(name))
	if err != nil {
		return fmt.Errorf("acme cache: seal %s: %w", name, err)
	}
	row := models.ACMECacheEntry{DirectoryID: c.DirectoryID, Name: name, DirectoryHost: c.DirectoryHost, DataEnc: sealed,
		NotBefore: notBefore, NotAfter: notAfter, UpdatedAt: c.now().UTC()}
	if err := c.DB.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "directory_id"}, {Name: "name"}},
		DoUpdates: clause.AssignmentColumns([]string{"directory_host", "data_enc", "not_before", "not_after", "updated_at"}),
	}).Create(&row).Error; err != nil {
		return fmt.Errorf("acme cache: write %s: %w", name, err)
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
