package privateca

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/localca"
)

func serial(t *testing.T, s *Source) string {
	t.Helper()
	return served(t, s).SerialNumber.String()
}

// TestSource_AuditBeforeLeaf (answer audit-before-leaf a): the tls.leaf_issued
// record is committed BEFORE the new leaf is served. While the audit write is
// in flight the old leaf is still the one served; when it fails the new leaf is
// never served (at start: the source refuses; on renewal: the old leaf stays),
// and once the audit sink is back the renewal goes through.
func TestSource_AuditBeforeLeaf(t *testing.T) {
	e := newEnv(t)

	// At start there is no older leaf: a failed audit refuses the start.
	e.audit.setFailLeaf(true)
	cfg, _ := testCfg(t)
	if _, err := Open(context.Background(), cfg, e.deps()); err == nil || !strings.Contains(err.Error(), "tls.leaf_issued") {
		t.Fatalf("first leaf with a failing audit: err = %v, want the start refused", err)
	}
	e.audit.setFailLeaf(false)
	o, err := Open(context.Background(), cfg, e.deps())
	if err != nil {
		t.Fatal(err)
	}
	s := o.Source
	old := serial(t, s)

	// Renewal while the audit write is in flight: the new serial must not be
	// served yet, and the old one still is.
	var sawDuring atomic.Bool
	e.audit.mu.Lock()
	e.audit.during = func(ev LeafIssued) {
		sawDuring.Store(true)
		c, err := s.GetCertificate(&tls.ClientHelloInfo{})
		if err != nil {
			t.Errorf("GetCertificate during the audit write: %v", err)
			return
		}
		if got := strings.ToLower(c.Leaf.SerialNumber.Text(16)); strings.TrimLeft(ev.Serial, "0") == strings.TrimLeft(got, "0") {
			t.Errorf("leaf %s is served before its tls.leaf_issued record was committed", ev.Serial)
		}
	}
	e.audit.mu.Unlock()

	// Due: move to the renewal margin; the audit sink is down.
	e.clock.Set(s.NotAfter().Add(-29 * 24 * time.Hour))
	e.audit.setFailLeaf(true)
	if err := s.RenewIfDue(context.Background()); err == nil {
		t.Fatal("renewal with a failing audit reported success")
	}
	if !sawDuring.Load() {
		t.Fatal("the audit hook did not run")
	}
	if got := serial(t, s); got != old {
		t.Fatalf("a leaf whose audit failed is served: serial %s, want the old %s", got, old)
	}
	if n := len(e.audit.failed); n == 0 || !strings.HasPrefix(e.audit.failed[n-1], "audit:") {
		t.Fatalf("tls.leaf_renewal_failed not recorded with step audit: %v", e.audit.failed)
	}
	if !strings.Contains(e.logs.String(), "still serving the current one") {
		t.Fatal("the failed renewal is not logged in plain words")
	}

	// Audit back: the next tick renews.
	e.audit.setFailLeaf(false)
	if err := s.RenewIfDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := serial(t, s); got == old {
		t.Fatal("renewal after the audit recovered did not serve a new leaf")
	}
	last := e.audit.issued[len(e.audit.issued)-1]
	if got := served(t, s); localca.Fingerprint(got.Raw) != last.Fingerprint {
		t.Fatalf("served leaf %s is not the last audited one %s", localca.Fingerprint(got.Raw), last.Fingerprint)
	}
}

// TestSource_RenewsAtThe30DayMark: with the defaults (90 d leaf, renew 30 d
// before expiry) nothing happens one hour before the margin; inside it a new
// leaf is served without a restart, valid for 90 d from then.
func TestSource_RenewsAtThe30DayMark(t *testing.T) {
	e := newEnv(t)
	o := mustOpen(t, e)
	s := o.Source
	first := served(t, s)
	margin := first.NotAfter.Add(-localca.DefaultRenewBefore)

	e.clock.Set(margin.Add(-time.Hour))
	if s.Due() {
		t.Fatal("due before the 30-day mark")
	}
	if err := s.RenewIfDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if served(t, s).SerialNumber.Cmp(first.SerialNumber) != 0 {
		t.Fatal("renewed before the 30-day mark")
	}

	e.clock.Set(margin.Add(time.Minute))
	if !s.Due() {
		t.Fatal("not due inside the 30-day margin")
	}
	if err := s.RenewIfDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	second := served(t, s)
	if second.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Fatal("not renewed at the 30-day mark")
	}
	if d := second.NotAfter.Sub(e.clock.Now()); d < localca.DefaultLeafLifetime-time.Hour || d > localca.DefaultLeafLifetime+time.Hour {
		t.Fatalf("renewed leaf valid for %s, want about %s", d, localca.DefaultLeafLifetime)
	}
	if s.Due() {
		t.Fatal("still due right after renewal")
	}
}

// TestSource_RunRenewsWithoutRestart: the ticker loop picks a due leaf up.
func TestSource_RunRenewsWithoutRestart(t *testing.T) {
	e := newEnv(t)
	s := mustOpen(t, e).Source
	old := serial(t, s)
	e.clock.Set(s.NotAfter().Add(-time.Hour))
	go s.Run(t.Context(), 5*time.Millisecond)
	deadline := time.Now().Add(10 * time.Second)
	for serial(t, s) == old {
		if time.Now().After(deadline) {
			t.Fatal("Run did not renew a due leaf")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestSource_SwapIsRaceFree: handshakes read the leaf while renewals swap it
// (run with -race); every certificate read is complete and verifies.
func TestSource_SwapIsRaceFree(t *testing.T) {
	e := newEnv(t)
	s := mustOpen(t, e).Source
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				c, err := s.GetCertificate(&tls.ClientHelloInfo{})
				if err != nil || c.Leaf == nil || c.PrivateKey == nil || len(c.Certificate) != 3 {
					t.Errorf("incomplete certificate served: %v", err)
					return
				}
			}
		})
	}
	for range 20 {
		e.clock.Advance(61 * 24 * time.Hour)
		if err := s.RenewIfDue(context.Background()); err != nil {
			t.Error(err)
			break
		}
	}
	close(stop)
	wg.Wait()
}

// TestNoKeyMaterialInStoreLogsOrAudit scans everything Keyorix writes during
// creation, start and renewal -- the CA row (every column), the export file,
// the logs and the audit records -- for the issuer key and the leaf keys, raw
// and PKCS#8, and for any cleartext PEM private key. The export holds the root
// key only encrypted.
func TestNoKeyMaterialInStoreLogsOrAudit(t *testing.T) {
	e := newEnv(t)
	cfg, export := testCfg(t)
	o, err := Open(context.Background(), cfg, e.deps())
	if err != nil {
		t.Fatal(err)
	}
	leafKeys := [][]byte{}
	grab := func() {
		c, _ := o.Source.GetCertificate(&tls.ClientHelloInfo{})
		k := c.PrivateKey.(*ecdsa.PrivateKey)
		raw, _ := k.Bytes()
		p8, _ := x509.MarshalPKCS8PrivateKey(k)
		leafKeys = append(leafKeys, raw, p8)
	}
	grab()
	e.clock.Set(o.Source.NotAfter().Add(-time.Hour))
	if err := o.Source.RenewIfDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	grab()

	r, _ := e.store.Load(context.Background(), ActiveID)
	issuerP8, err := e.sealer.Open(r.IssuerKeySealed, aad(r))
	if err != nil {
		t.Fatal(err)
	}
	ik, _ := x509.ParsePKCS8PrivateKey(issuerP8)
	issuerRaw, _ := ik.(*ecdsa.PrivateKey).Bytes()
	secrets := append([][]byte{issuerP8, issuerRaw}, leafKeys...)

	var hay bytes.Buffer
	hay.Write(r.RootCertDER)
	hay.Write(r.IssuerCertDER)
	hay.Write(r.IssuerKeySealed)
	hay.WriteString(strings.Join(r.Names, ",") + r.RootKeyMode + r.RootKeyExportPath)
	blob, _ := os.ReadFile(export)
	hay.Write(blob)
	hay.WriteString(e.logs.String())
	for _, ev := range e.audit.created {
		hay.WriteString(ev.RootFingerprint + ev.IssuerFingerprint + ev.RootKeyMode)
	}
	for _, ev := range e.audit.issued {
		hay.WriteString(ev.Serial + ev.Fingerprint + strings.Join(ev.SANs, ","))
	}
	var st bytes.Buffer
	WriteBanner(&st, o.Status, true)
	hay.Write(st.Bytes())

	for i, s := range secrets {
		if len(s) < 16 {
			t.Fatalf("secret %d too short to scan for", i)
		}
		if bytes.Contains(hay.Bytes(), s) {
			t.Fatalf("key material %d found in the store, export, logs, audit or banner", i)
		}
	}
	if bytes.Contains(hay.Bytes(), []byte("BEGIN PRIVATE KEY")) || bytes.Contains(hay.Bytes(), []byte("BEGIN EC PRIVATE KEY")) {
		t.Fatal("a cleartext PEM private key was written")
	}
	if !bytes.Contains(blob, []byte("KEYORIX ENCRYPTED ROOT KEY")) {
		t.Fatal("the export is not the encrypted root-key format")
	}
}

// TestSource_PanicInRenewalKeepsLeaf: a panic in a renewal step (the audit
// write does not recover its own) is a failed renewal on the ticker goroutine,
// not a crash: the current leaf stays served.
func TestSource_PanicInRenewalKeepsLeaf(t *testing.T) {
	e := newEnv(t)
	s := mustOpen(t, e).Source
	old := serial(t, s)
	e.audit.mu.Lock()
	e.audit.during = func(LeafIssued) { panic("audit writer blew up") }
	e.audit.mu.Unlock()
	e.clock.Set(s.NotAfter().Add(-time.Hour))
	err := s.RenewIfDue(context.Background())
	if err == nil || !strings.Contains(err.Error(), "panic") {
		t.Fatalf("err = %v, want the panic as a failed renewal", err)
	}
	if serial(t, s) != old {
		t.Fatal("a leaf was swapped in despite the panic")
	}
}

// TestSource_CheckInterval (review finding 3): the ticker never lets a leaf
// expire between two checks, whatever renew_before is.
func TestSource_CheckInterval(t *testing.T) {
	for _, c := range []struct{ renew, want time.Duration }{
		{30 * 24 * time.Hour, RenewCheckInterval},
		{4 * time.Hour, RenewCheckInterval},
		{time.Minute, 15 * time.Second},
		{time.Millisecond, minCheckInterval},
	} {
		s := &Source{renewBefore: c.renew}
		if got := s.CheckInterval(); got != c.want {
			t.Errorf("renew_before %s: CheckInterval %s, want %s", c.renew, got, c.want)
		}
	}
}

// TestSource_NoReissueAtIssuerExpiry (review finding 6): once the leaf ends
// with the issuer, a due tick issues nothing (no audit record every hour) and
// warns to rotate the CA.
func TestSource_NoReissueAtIssuerExpiry(t *testing.T) {
	e := newEnv(t)
	s := mustOpen(t, e).Source
	e.clock.Set(s.issuerNotAfter.Add(-10 * 24 * time.Hour))
	if err := s.RenewIfDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !s.NotAfter().Equal(s.issuerNotAfter.Truncate(time.Second)) {
		t.Fatalf("leaf %s, want capped at the issuer's %s", s.NotAfter(), s.issuerNotAfter)
	}
	issued := len(e.audit.issued)
	for range 5 {
		e.clock.Advance(time.Hour)
		if err := s.RenewIfDue(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(e.audit.issued) != issued {
		t.Fatalf("%d leaves issued at the issuer's expiry, want none", len(e.audit.issued)-issued)
	}
	if n := strings.Count(e.logs.String(), "a new CA is needed"); n != 1 {
		t.Fatalf("new-CA warning logged %d times, want once", n)
	}
}
