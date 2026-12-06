package acmecert

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/tableprobe"
)

// CertStatus is one obtained certificate as `admin tls status` shows it.
type CertStatus struct {
	Name string
	// NotBefore zero (unknown) makes the renewal window the 30-day maximum.
	NotBefore time.Time
	NotAfter  time.Time
	UpdatedAt time.Time
}

// Status is source acme's state as stored in the database: public columns
// only, so it needs no DEK and works while the server runs.
type Status struct {
	Names         []string
	DirectoryHost string
	Challenge     string
	Port          string
	Certificates  []CertStatus
}

// ReadStatus reads the certificates the cache holds for cfg's directory (not
// another directory's, not the account key, tokens or leases).
func ReadStatus(ctx context.Context, db *gorm.DB, cfg *config.Config) (Status, error) {
	a := cfg.Server.Certificates.ACME
	st := Status{Names: cfg.Server.Certificates.Names, DirectoryHost: a.ACMEDirectoryHost(), Challenge: ChallengeFor(cfg.Server.HTTP.Port), Port: cfg.Server.HTTP.Port}
	has, err := tableprobe.Exists(db, &models.ACMECacheEntry{})
	if err != nil {
		return st, fmt.Errorf("the ACME cache could not be read: %w", err)
	}
	if !has {
		return st, nil
	}
	var rows []models.ACMECacheEntry
	if err := db.WithContext(ctx).Select("name, not_before, not_after, updated_at").
		Where("directory_id = ? AND not_after IS NOT NULL", DirectoryID(DirectoryURLOf(a))).Order("name").Find(&rows).Error; err != nil {
		return st, fmt.Errorf("the ACME cache could not be read: %w", err)
	}
	for _, r := range rows {
		if kindOf(r.Name) != kindCertificate {
			continue
		}
		cs := CertStatus{Name: r.Name, NotAfter: r.NotAfter.UTC(), UpdatedAt: r.UpdatedAt.UTC()}
		if r.NotBefore != nil {
			cs.NotBefore = r.NotBefore.UTC()
		}
		st.Certificates = append(st.Certificates, cs)
	}
	return st, nil
}

// WriteStatus prints st.
func WriteStatus(w io.Writer, st Status, now time.Time) {
	_, _ = fmt.Fprintf(w, "Certificate source  acme (ADR-126), names: %s\n", strings.Join(st.Names, ", "))
	_, _ = fmt.Fprintf(w, "ACME directory      %s\n", st.DirectoryHost)
	if st.Challenge == ChallengeTLSALPN {
		_, _ = fmt.Fprintf(w, "Challenge           TLS-ALPN-01 on the HTTPS listener (port 443)\n")
	} else {
		_, _ = fmt.Fprintf(w, "Challenge           HTTP-01 on port 80 (the HTTPS listener is on port %s)\n", st.Port)
	}
	if len(st.Certificates) == 0 {
		_, _ = fmt.Fprintln(w, "Certificates        no certificate obtained yet: the server obtains one at its first start once the CA can validate the challenge (see the server log)")
		return
	}
	for i, c := range st.Certificates {
		label := "Certificates       "
		if i > 0 {
			label = "                   "
		}
		left := c.NotAfter.Sub(now)
		note := fmt.Sprintf("%d days left", int(left.Hours()/24))
		switch {
		case left <= 0:
			note = "EXPIRED"
		case renewalOverdue(c.NotBefore, c.NotAfter, now):
			note += ", renewal overdue: see the server log"
		}
		_, _ = fmt.Fprintf(w, "%s %s  valid until %s (%s), stored %s\n", label, c.Name, c.NotAfter.Format(time.RFC3339), note, c.UpdatedAt.Format(time.RFC3339))
	}
}
