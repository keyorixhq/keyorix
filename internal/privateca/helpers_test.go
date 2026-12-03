package privateca

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
)

const testPassphrase = "correct horse battery staple 42"

// memStore is an in-memory Store; its lock is a mutex, like the advisory lock.
type memStore struct {
	lock    sync.Mutex
	mu      sync.Mutex
	rows    map[string]*Record
	failGet error
}

func newMemStore() *memStore { return &memStore{rows: map[string]*Record{}} }

func (m *memStore) WithCreationLock(ctx context.Context, fn func(context.Context) error) error {
	m.lock.Lock()
	defer m.lock.Unlock()
	return fn(ctx)
}

func (m *memStore) Load(_ context.Context, id string) (*Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failGet != nil {
		return nil, m.failGet
	}
	r, ok := m.rows[id]
	if !ok {
		return nil, nil
	}
	c := *r
	return &c, nil
}

func (m *memStore) InsertIfAbsent(_ context.Context, r *Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.rows[r.ID]; !ok {
		c := *r
		m.rows[r.ID] = &c
	}
	return nil
}

func (m *memStore) MarkCreatedAudited(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rows[id]
	if !ok {
		return errors.New("not found")
	}
	r.CreatedAudited = true
	return nil
}

// aeadSealer stands in for the DEK: AES-256-GCM with the AAD.
type aeadSealer struct{ key []byte }

func newSealer(t *testing.T) aeadSealer {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return aeadSealer{key: k}
}

func (s aeadSealer) gcm() cipher.AEAD {
	b, _ := aes.NewCipher(s.key)
	g, _ := cipher.NewGCM(b)
	return g
}

func (s aeadSealer) Seal(pt, aad []byte) ([]byte, error) {
	g := s.gcm()
	n := make([]byte, g.NonceSize())
	_, _ = rand.Read(n)
	return g.Seal(n, n, pt, aad), nil
}

func (s aeadSealer) Open(ct, aad []byte) ([]byte, error) {
	g := s.gcm()
	if len(ct) < g.NonceSize() {
		return nil, errors.New("short")
	}
	return g.Open(nil, ct[:g.NonceSize()], ct[g.NonceSize():], aad)
}

// fakeAudit records events; failLeaf / failCA make the gating writes fail.
type fakeAudit struct {
	mu       sync.Mutex
	failLeaf bool
	failCA   bool
	created  []CACreated
	issued   []LeafIssued
	failed   []string
	// during runs inside AuditTLSLeafIssued (before the leaf may be served).
	during func(LeafIssued)
}

func (a *fakeAudit) AuditTLSCACreated(_ context.Context, e CACreated) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failCA {
		return errors.New("audit sink down")
	}
	a.created = append(a.created, e)
	return nil
}

func (a *fakeAudit) AuditTLSLeafIssued(_ context.Context, e LeafIssued) error {
	a.mu.Lock()
	during, fail := a.during, a.failLeaf
	a.mu.Unlock()
	if during != nil {
		during(e)
	}
	if fail {
		return errors.New("audit sink down")
	}
	a.mu.Lock()
	a.issued = append(a.issued, e)
	a.mu.Unlock()
	return nil
}

func (a *fakeAudit) AuditTLSLeafRenewalFailed(_ context.Context, step, class string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failed = append(a.failed, step+":"+class)
}

func (a *fakeAudit) setFailLeaf(v bool) { a.mu.Lock(); a.failLeaf = v; a.mu.Unlock() }

// clock is an injectable, advanceable clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Set(t time.Time)         { c.mu.Lock(); c.t = t; c.mu.Unlock() }
func newClock() *clock                   { return &clock{t: time.Now().UTC().Truncate(time.Second)} }
func (c *clock) Advance(d time.Duration) { c.Set(c.Now().Add(d)) }

// logSink captures Logf output for the key-material scan.
type logSink struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logSink) Logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.b, f+"\n", a...)
}

func (l *logSink) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// testCfg is a private-ca config exporting to dir/usb/root.key.
func testCfg(t *testing.T, names ...string) (*config.Config, string) {
	t.Helper()
	if len(names) == 0 {
		names = []string{"keyorix.lab.example", "10.20.0.5"}
	}
	usb := filepath.Join(t.TempDir(), "usb")
	if err := os.MkdirAll(usb, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.Certificates = config.CertificatesConfig{
		Source: config.CertSourcePrivateCA, Names: names,
		PrivateCA: config.PrivateCAConfig{RootKeyExportPath: filepath.Join(usb, "root.key")},
	}
	return cfg, cfg.Server.Certificates.PrivateCA.RootKeyExportPath
}

type env struct {
	store  *memStore
	sealer aeadSealer
	audit  *fakeAudit
	clock  *clock
	logs   *logSink
	data   string
}

func newEnv(t *testing.T) *env {
	t.Setenv(PassphraseEnv, testPassphrase)
	return &env{store: newMemStore(), sealer: newSealer(t), audit: &fakeAudit{}, clock: newClock(), logs: &logSink{}, data: t.TempDir()}
}

func (e *env) deps() Deps {
	return Deps{Store: e.store, Sealer: e.sealer, Audit: e.audit, Replica: "node-1", DataDirs: []string{e.data}, Now: e.clock.Now, Logf: e.logs.Logf}
}
