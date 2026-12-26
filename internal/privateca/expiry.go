package privateca

import (
	"context"
	"crypto/x509"
	"fmt"
	"time"
)

// ExpiryNoticeWithin is how far ahead of the CA's end the expiry notice starts
// (ADR-126 2.3): a posture deviation and a daily log line. Rotating a private CA
// means installing the new root on every client, so the notice comes long
// before the issuer-renewal line that the leaf lifetime bounds.
const ExpiryNoticeWithin = 180 * 24 * time.Hour

// expiryNoticeEvery rate-limits the expiry notice in the log.
const expiryNoticeEvery = 24 * time.Hour

// CAEnd is the end of a CA: the earlier of its root's and its issuer's
// NotAfter. From that instant no leaf can be issued and the server refuses to
// start in private-ca mode.
func CAEnd(rootDER, issuerDER []byte) (time.Time, error) {
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return time.Time{}, fmt.Errorf("the private CA's root certificate is damaged: %w", err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		return time.Time{}, fmt.Errorf("the private CA's issuer certificate is damaged: %w", err)
	}
	if issuer.NotAfter.Before(root.NotAfter) {
		return issuer.NotAfter.UTC(), nil
	}
	return root.NotAfter.UTC(), nil
}

// ExpiryNotice is the expiry notice for a CA that ends at end, judged at now:
// "" while more than ExpiryNoticeWithin remains.
func ExpiryNotice(end, now time.Time) string {
	left := end.Sub(now)
	if left > ExpiryNoticeWithin {
		return ""
	}
	date := end.UTC().Format(time.RFC3339)
	if left <= 0 {
		return fmt.Sprintf("the private CA expired on %s: the server refuses to start in private-ca mode and clients refuse it; activate a staged CA (`keyorix-server admin tls rotate-ca --activate --confirm`) or create one (`keyorix-server admin tls rotate-ca --now --lock-out-clients --confirm`), then install its root on every client", date)
	}
	return fmt.Sprintf("the private CA expires on %s (%d days left): from then on the server refuses to start in private-ca mode and clients refuse it; stage a new CA now (`keyorix-server admin tls rotate-ca --confirm`), install its root on every client, then activate it (`--activate --confirm`)", date, daysLeft(left))
}

// daysLeft rounds up: 1 hour left is "1 days left", not 0.
func daysLeft(d time.Duration) int {
	day := 24 * time.Hour
	return int((d + day - 1) / day)
}

// ExpiryNoticeOf reads the active CA in store and returns its end and its
// expiry notice at now (notice "" while more than ExpiryNoticeWithin remains).
// ok is false when there is no CA. It decrypts nothing.
func ExpiryNoticeOf(ctx context.Context, store Store, now time.Time) (end time.Time, notice string, ok bool, err error) {
	r, err := store.Load(ctx, ActiveID)
	if err != nil {
		return time.Time{}, "", false, fmt.Errorf("the private CA row could not be read: %w", err)
	}
	if r == nil {
		return time.Time{}, "", false, nil
	}
	if end, err = CAEnd(r.RootCertDER, r.IssuerCertDER); err != nil {
		return time.Time{}, "", false, err
	}
	return end, ExpiryNotice(end, now), true, nil
}
