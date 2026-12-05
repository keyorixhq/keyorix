package privateca

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/localca"
)

// TestOpen_ForgedPendingRowIsNotPublished: a pending row written by someone
// who can write the tls_ca table but does not hold the DEK (a root they
// generated, an issuer key that does not open under the DEK with the row's
// AAD) is refused by Open, so its root never reaches export_ca_file or the
// banner. Covers a non-envelope key and the active row's real sealed key
// copied next to the forged root (the AAD binds id and certificates).
func TestOpen_ForgedPendingRowIsNotPublished(t *testing.T) {
	cases := map[string]func(active *CARow) []byte{
		"not a sealed key":           func(*CARow) []byte { return []byte("not a sealed key") },
		"active row's key copied in": func(a *CARow) []byte { return append([]byte(nil), a.IssuerKeySealed...) },
	}
	for name, sealed := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			cfg, _ := testCfg(t)
			if _, err := Open(context.Background(), cfg, e.deps()); err != nil {
				t.Fatal(err)
			}
			active, err := e.store.Load(context.Background(), ActiveID)
			if err != nil || active == nil {
				t.Fatalf("active row: %v %v", active, err)
			}
			forged, err := localca.CreateCA(localca.CAParams{
				Names: cfg.Server.Certificates.Names, Mode: localca.RootKeyDiscard, Clock: e.clock.Now,
			})
			if err != nil {
				t.Fatal(err)
			}
			e.store.rows[PendingID] = &CARow{
				ID: PendingID, RootCertDER: forged.RootCertDER, IssuerCertDER: forged.IssuerCertDER,
				IssuerKeySealed: sealed(active), Names: cfg.Server.Certificates.Names,
				RootKeyMode: "discard", CreatedAt: e.clock.Now(), CreatedAudited: true,
			}

			o, err := Open(context.Background(), cfg, e.deps())
			if o != nil {
				for _, der := range o.PublishedDER {
					if bytes.Equal(der, forged.RootCertDER) {
						t.Fatalf("forged pending root %s published in export_ca_file bundle (%d roots)",
							localca.Fingerprint(forged.RootCertDER), len(o.PublishedDER))
					}
				}
				if o.Status.PendingFingerprint != "" {
					t.Fatalf("forged pending root shown in the banner: %s", o.Status.PendingFingerprint)
				}
			}
			if err == nil {
				t.Fatal("Open must refuse a pending row whose issuer key does not open under the DEK")
			}
			if !strings.Contains(err.Error(), "rotate-ca --cancel") {
				t.Fatalf("the refusal must name the way out: %v", err)
			}
		})
	}
}

// TestOpen_RealPendingRowIsPublished: the guard above does not refuse a staged
// CA that rotate-ca wrote under the DEK.
func TestOpen_RealPendingRowIsPublished(t *testing.T) {
	e := newEnv(t)
	cfg, _ := testCfg(t)
	if _, err := Open(context.Background(), cfg, e.deps()); err != nil {
		t.Fatal(err)
	}
	pl, err := PlanRotation(context.Background(), e.rdeps(), RotateStage, newExportPC(t, cfg), cfg.Server.Certificates.Names)
	if err != nil {
		t.Fatal(err)
	}
	if err := pl.Commit(context.Background(), e.rdeps()); err != nil {
		t.Fatal(err)
	}
	pl.Wipe()
	o, err := Open(context.Background(), cfg, e.deps())
	if err != nil {
		t.Fatal(err)
	}
	r2 := rootFP(t, e.store, PendingID)
	if len(o.PublishedDER) != 2 || localca.Fingerprint(o.PublishedDER[1]) != r2 || o.Status.PendingFingerprint != r2 {
		t.Fatalf("a real staged root must be published: %d roots, pending %q", len(o.PublishedDER), o.Status.PendingFingerprint)
	}
}
