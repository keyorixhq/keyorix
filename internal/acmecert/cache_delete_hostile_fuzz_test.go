package acmecert

// cache_delete_hostile_fuzz_test.go: FuzzACMECacheDeleteHostile drives the real
// autocert.Manager of a Source against the fake ACME CA while one authorization
// fails, with a counting wrapper around the real Cache and a fault program on
// the cache's database reads.
//
// What autocert (golang.org/x/crypto v0.60.0, acme/autocert/autocert.go) calls
// Cache.Delete for, read from the module source: deleteCertToken (l.845, name
// "<domain>+token", started by the cleanup of a fulfilled tls-alpn-01 challenge,
// l.812) and deleteHTTPToken (l.889, name "<token>+http-01", cleanup of a
// fulfilled http-01 challenge, l.820). Nothing else in the package deletes: no
// certificate, no account key. Rules checked (D = delete, G = get, R = rows):
//
//	D1  every Delete names an entry of kind token that autocert itself Put
//	    during the same attempt (never a certificate, account key or lease)
//	R1  every certificate and account-key row present before the failed order
//	    is present afterwards, byte for byte
//	G1  ErrCacheMiss is returned only for a genuine miss: never when a database
//	    read in that call failed, never over a row that is there (an
//	    undecryptable entry, a tampered one); the one documented exception is
//	    an expired certificate, which reads as a miss so autocert orders
//	G2  an entry whose bytes were corrupted never comes back as data
//	L1  liveness (no fault program): the order did fail at the authorization,
//	    autocert put and deleted its challenge token(s) through the wrapper
//
// Not verified: autocert's goroutine/FD behaviour (no census), the production
// wiring beyond Source.New (the manager's Cache is swapped after New), Delete
// failures (the harness never fails a write), PostgreSQL (SQLite only), a
// certificate that is due but still valid (no order happens then), and the
// handshake path of a TLS listener (GetCertificate is called directly).

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme/autocert"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/acmecert/acmefake"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// deleteProg is the decoded fault program. Every byte string decodes; the
// empty one is the pristine control.
type deleteProg struct {
	readFault int  // 0 none, 1 fail read #readAt once, 2 fail every read from #readAt
	readAt    int  // index among the attempt's database reads
	corrupt   int  // 0 none, 1 flip a cert byte, 2 flip an account byte, 3 cert emptied, 4 swap cert/account bytes, 5 account emptied
	http01    bool // also offer http-01 (the HTTP handler was built)
	cold      bool // no account key in the cache before the failed order
}

func decodeDeleteProg(b []byte) deleteProg {
	at := func(i int) byte {
		if i < len(b) {
			return b[i]
		}
		return 0
	}
	p := deleteProg{readAt: int(at(1)) % 16, http01: at(3)&1 != 0, cold: at(3)&2 != 0}
	if v := at(0); v >= 192 {
		p.readFault = 1 + int(v-192)%2
	}
	if v := at(2); v >= 160 {
		p.corrupt = 1 + int(v-160)%5
	}
	return p
}

func (p deleteProg) pristine() bool { return p.readFault == 0 && p.corrupt == 0 }

type faultKey struct{}

// callFaults counts the injected read failures inside one Cache.Get call.
type callFaults struct{ n atomic.Int32 }

type getRecord struct {
	Name        string
	Err         error
	Faulted     bool // a database read inside this Get was failed by the program
	RowPresent  bool // the row existed after the call (read on an unfaulted connection)
	ExpiredCert bool // ... and it is a certificate that decrypts and has expired
	Corrupted   bool // the program corrupted this row
}

// recordingCache is the counting wrapper handed to the manager.
type recordingCache struct {
	inner     *Cache
	probe     *gorm.DB // unfaulted connection
	corrupted map[string]bool

	mu       sync.Mutex
	tokenPut map[string]bool
	deletes  []string
	gets     []getRecord
}

var _ autocert.Cache = (*recordingCache)(nil)

func (r *recordingCache) Get(ctx context.Context, name string) ([]byte, error) {
	cf := &callFaults{}
	data, err := r.inner.Get(context.WithValue(ctx, faultKey{}, cf), name)
	rec := getRecord{Name: name, Err: err, Faulted: cf.n.Load() > 0, Corrupted: r.corrupted[name]}
	var rows []models.ACMECacheEntry
	if e := r.probe.Where("directory_id = ? AND name = ?", r.inner.DirectoryID, name).Limit(1).Find(&rows).Error; e == nil && len(rows) > 0 {
		rec.RowPresent = true
		if kindOf(name) == kindCertificate {
			if pt, e := r.inner.Sealer.Open(rows[0].DataEnc, r.inner.aad(name)); e == nil {
				if leaf, e := leafOf(pt); e == nil && !leaf.NotAfter.After(time.Now()) {
					rec.ExpiredCert = true
				}
			}
		}
	}
	r.mu.Lock()
	r.gets = append(r.gets, rec)
	r.mu.Unlock()
	return data, err
}

func (r *recordingCache) Put(ctx context.Context, name string, data []byte) error {
	if kindOf(name) == kindToken {
		r.mu.Lock()
		r.tokenPut[name] = true
		r.mu.Unlock()
	}
	return r.inner.Put(ctx, name, data)
}

func (r *recordingCache) Delete(ctx context.Context, name string) error {
	r.mu.Lock()
	r.deletes = append(r.deletes, name)
	r.mu.Unlock()
	return r.inner.Delete(ctx, name)
}

func (r *recordingCache) snapshotCalls() (puts map[string]bool, deletes []string, gets []getRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	puts = map[string]bool{}
	for k := range r.tokenPut {
		puts[k] = true
	}
	return puts, append([]string(nil), r.deletes...), append([]getRecord(nil), r.gets...)
}

// judgeDeletes is D1.
func judgeDeletes(deletes []string, tokenPut map[string]bool) []string {
	var v []string
	for _, n := range deletes {
		switch {
		case kindOf(n) != kindToken:
			v = append(v, "D1: Cache.Delete called for a name that is not a challenge token (kind certificate, account key or lease)")
		case !tokenPut[n]:
			v = append(v, "D1: Cache.Delete called for a challenge token name autocert did not put in this attempt")
		}
	}
	return v
}

// judgeRows is R1: before and after map entry name to sealed bytes; leases and
// tokens are transient and not compared.
func judgeRows(before, after map[string][]byte) []string {
	var v []string
	for n, b := range before {
		if k := kindOf(n); k == kindLease || k == kindToken {
			continue
		}
		a, ok := after[n]
		switch {
		case !ok:
			v = append(v, "R1: an entry present before the failed order is gone (kind "+kindName(n)+")")
		case string(a) != string(b):
			v = append(v, "R1: an entry present before the failed order was rewritten (kind "+kindName(n)+")")
		}
	}
	return v
}

func kindName(n string) string {
	switch kindOf(n) {
	case kindAccount:
		return "account"
	case kindCertificate:
		return "certificate"
	case kindToken:
		return "token"
	}
	return "lease"
}

// judgeGets is G1 and G2.
func judgeGets(gets []getRecord) []string {
	var v []string
	for _, g := range gets {
		miss := errors.Is(g.Err, autocert.ErrCacheMiss)
		switch {
		case miss && g.Faulted:
			v = append(v, "G1: a failed database read inside Get was reported as ErrCacheMiss (kind "+kindName(g.Name)+")")
		case miss && g.RowPresent && !g.ExpiredCert:
			v = append(v, "G1: ErrCacheMiss over a row that is present and not an expired certificate (kind "+kindName(g.Name)+", corrupted="+boolText(g.Corrupted)+")")
		case g.Err == nil && g.Corrupted:
			v = append(v, "G2: a corrupted entry was returned as data (kind "+kindName(g.Name)+")")
		}
	}
	return v
}

func boolText(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func snapshotRows(t *testing.T, db *gorm.DB, dir string) map[string][]byte {
	t.Helper()
	var rows []models.ACMECacheEntry
	if err := db.Where("directory_id = ?", dir).Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	m := map[string][]byte{}
	for _, r := range rows {
		m[r.Name] = append([]byte(nil), r.DataEnc...)
	}
	return m
}

// runDeleteHostile runs one program and returns the violations.
func runDeleteHostile(t *testing.T, p deleteProg) []string {
	t.Helper()
	clearEABEnv(t)
	ca := acmefake.New(t) // no TLSALPNAddr / HTTP01Addr: every challenge validation fails
	path := newDBPath(t)
	sealer := newSealer(t)
	dir := DirectoryID(ca.DirectoryURL())
	probe := openSQLite(t, path)

	newSrc := func(db *gorm.DB) *Source {
		src, err := New(acmeConfig(ca.DirectoryURL(), "443"), Deps{
			DB: db, Sealer: sealer, Audit: &fakeAuditor{}, Replica: "hostile", HTTPClient: ca.HTTPClient(), Logf: func(string, ...any) {},
		})
		if err != nil {
			t.Fatal(err)
		}
		return src
	}
	attempt := func(src *Source) error {
		done := make(chan error, 1)
		go func() {
			_, err := src.GetCertificate(probeHello(testDomain))
			done <- err
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(60 * time.Second):
			t.Fatalf("O2: GetCertificate did not return within 60s")
			return nil
		}
	}
	tokenRows := func() int {
		n := 0
		for name := range snapshotRows(t, probe, dir) {
			if kindOf(name) == kindToken {
				n++
			}
		}
		return n
	}
	settle := func() {
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && tokenRows() > 0; time.Sleep(20 * time.Millisecond) {
		}
	}

	// Setup: a first failed order creates the account key (its Put is autocert's
	// own); then an expired certificate is seeded the way an earlier run left it.
	if !p.cold {
		if err := attempt(newSrc(openSQLite(t, path))); err == nil {
			t.Fatalf("setup: the order unexpectedly succeeded")
		}
		settle()
	}
	seed := &Cache{DB: openSQLite(t, path), Sealer: sealer, DirectoryID: dir, DirectoryHost: "hostile"}
	now := time.Now()
	if err := seed.Put(context.Background(), testDomain, ca.IssueEntryValidity(t, testDomain, now.Add(-100*24*time.Hour), now.Add(-time.Hour))); err != nil {
		t.Fatalf("setup: seed certificate: %v", err)
	}

	// Corruption of rows the failed order must leave alone.
	corrupted := map[string]bool{}
	setBytes := func(name string, b []byte) {
		res := probe.Model(&models.ACMECacheEntry{}).Where("directory_id = ? AND name = ?", dir, name).Update("data_enc", b)
		if res.Error != nil {
			t.Fatal(res.Error)
		}
		if res.RowsAffected > 0 {
			corrupted[name] = true
		}
	}
	rowsNow := snapshotRows(t, probe, dir)
	flip := func(b []byte) []byte {
		c := append([]byte(nil), b...)
		if len(c) > 0 {
			c[len(c)/2] ^= 0x01
		}
		return c
	}
	const acct = "acme_account+key"
	switch p.corrupt {
	case 1:
		setBytes(testDomain, flip(rowsNow[testDomain]))
	case 2:
		if b, ok := rowsNow[acct]; ok {
			setBytes(acct, flip(b))
		}
	case 3:
		setBytes(testDomain, []byte{0})
	case 4:
		if b, ok := rowsNow[acct]; ok {
			setBytes(acct, rowsNow[testDomain])
			setBytes(testDomain, b)
		}
	case 5:
		if _, ok := rowsNow[acct]; ok {
			setBytes(acct, []byte{0})
		}
	}
	before := snapshotRows(t, probe, dir)
	if _, ok := before[testDomain]; !ok {
		t.Fatalf("setup: the certificate row is missing before the failed order")
	}
	if _, ok := before[acct]; !ok && !p.cold {
		t.Fatalf("setup: the account key row is missing before the failed order")
	}

	// The failed order, on a fresh manager (autocert keeps a failed order's
	// error for a minute), reading through the fault program.
	db := openSQLite(t, path)
	var reads atomic.Int32
	if err := db.Callback().Query().Before("gorm:query").Register("kx:hostile-read-fault", func(tx *gorm.DB) {
		n := int(reads.Add(1)) - 1
		if (p.readFault == 1 && n == p.readAt) || (p.readFault == 2 && n >= p.readAt) {
			if cf, _ := tx.Statement.Context.Value(faultKey{}).(*callFaults); cf != nil {
				cf.n.Add(1)
			}
			_ = tx.AddError(errors.New("kx hostile: injected database read failure"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	src := newSrc(db)
	rc := &recordingCache{inner: src.cache, probe: probe, corrupted: corrupted, tokenPut: map[string]bool{}}
	src.m.Cache = rc
	if p.http01 {
		_ = src.HTTPHandler() // makes autocert offer http-01 after tls-alpn-01
	}
	err := attempt(src)

	// autocert deletes the tokens from goroutines it starts as the order ends.
	puts, _, _ := rc.snapshotCalls()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if _, d, _ := rc.snapshotCalls(); len(d) >= len(puts) {
			break
		}
	}
	time.Sleep(150 * time.Millisecond)
	puts, deletes, gets := rc.snapshotCalls()

	var v []string
	v = append(v, judgeDeletes(deletes, puts)...)
	v = append(v, judgeRows(before, snapshotRows(t, probe, dir))...)
	v = append(v, judgeGets(gets)...)
	if p.pristine() {
		switch {
		case err == nil:
			v = append(v, "L1: the order succeeded although no challenge can validate")
		case len(ca.Issued()) != 0 || len(ca.Validated()) != 0 || ca.FailedOrders() != 0:
			v = append(v, "L1: the fake CA did not fail at the authorization (issued, validated or refused orders seen)")
		case len(puts) == 0:
			v = append(v, "L1: autocert put no challenge token: the authorization was never reached")
		case len(deletes) == 0:
			v = append(v, "L1: autocert deleted no challenge token: the wrapper saw no Delete")
		case p.http01 && len(puts) < 2:
			v = append(v, "L1: http-01 was enabled but only one challenge token was put")
		}
	}
	return v
}

func FuzzACMECacheDeleteHostile(f *testing.F) {
	f.Add([]byte{})               // pristine control
	f.Add([]byte{0, 0, 0, 1})     // + http-01
	f.Add([]byte{0, 0, 0, 2})     // no account key before the order
	f.Add([]byte{192, 0})         // first read fails
	f.Add([]byte{192, 1})         // second read fails
	f.Add([]byte{192, 2})         // third read fails
	f.Add([]byte{192, 4})         // fifth read fails
	f.Add([]byte{193, 0})         // every read fails
	f.Add([]byte{193, 1})         // every read from the second fails
	f.Add([]byte{193, 3, 0, 1})   // from the fourth, with http-01
	f.Add([]byte{0, 0, 160})      // certificate byte flipped
	f.Add([]byte{0, 0, 161})      // account byte flipped
	f.Add([]byte{0, 0, 162})      // certificate emptied
	f.Add([]byte{0, 0, 163})      // certificate and account bytes swapped
	f.Add([]byte{0, 0, 164})      // account emptied
	f.Add([]byte{192, 1, 160, 1}) // read fault and corruption and http-01
	f.Add([]byte{0, 0, 161, 2})   // account corruption without an account (no-op)
	f.Fuzz(func(t *testing.T, prog []byte) {
		if v := runDeleteHostile(t, decodeDeleteProg(prog)); len(v) > 0 {
			for _, s := range v {
				t.Error(s)
			}
			t.FailNow()
		}
	})
}

// TestACMECacheDeleteHostile_JudgesDetectPlantedDefects feeds each rule a
// record of the defect it exists for, and a clean record that must stay silent.
func TestACMECacheDeleteHostile_JudgesDetectPlantedDefects(t *testing.T) {
	has := func(v []string, prefix string) bool {
		for _, s := range v {
			if len(s) >= len(prefix) && s[:len(prefix)] == prefix {
				return true
			}
		}
		return false
	}
	tok := map[string]bool{"demo.keyorix.com+token": true, "abc+http-01": true}
	for _, name := range []string{"demo.keyorix.com", "demo.keyorix.com+rsa", "acme_account+key", "acme_account.key", leaseName("x")} {
		if !has(judgeDeletes([]string{name}, tok), "D1") {
			t.Errorf("D1 silent on a Delete of kind %s", kindName(name))
		}
	}
	if !has(judgeDeletes([]string{"other.example+token"}, tok), "D1") {
		t.Error("D1 silent on a token autocert did not put")
	}
	if v := judgeDeletes([]string{"demo.keyorix.com+token", "abc+http-01"}, tok); len(v) != 0 {
		t.Errorf("D1 fired on autocert's own deletes: %v", v)
	}

	before := map[string][]byte{"demo.keyorix.com": {1}, "acme_account+key": {2}, "x+token": {3}, leaseName("y"): {4}}
	if !has(judgeRows(before, map[string][]byte{"acme_account+key": {2}}), "R1") {
		t.Error("R1 silent on a deleted certificate row")
	}
	if !has(judgeRows(before, map[string][]byte{"demo.keyorix.com": {1}, "acme_account+key": {9}}), "R1") {
		t.Error("R1 silent on a rewritten account row")
	}
	if v := judgeRows(before, map[string][]byte{"demo.keyorix.com": {1}, "acme_account+key": {2}}); len(v) != 0 {
		t.Errorf("R1 fired although certificate and account are intact (tokens and leases are transient): %v", v)
	}

	miss := autocert.ErrCacheMiss
	if !has(judgeGets([]getRecord{{Name: "demo.keyorix.com", Err: miss, Faulted: true}}), "G1") {
		t.Error("G1 silent on a read failure reported as a miss")
	}
	if !has(judgeGets([]getRecord{{Name: "demo.keyorix.com", Err: miss, RowPresent: true, Corrupted: true}}), "G1") {
		t.Error("G1 silent on a miss over an undecryptable certificate")
	}
	if !has(judgeGets([]getRecord{{Name: "acme_account+key", Err: miss, RowPresent: true}}), "G1") {
		t.Error("G1 silent on a miss over a present account key")
	}
	if !has(judgeGets([]getRecord{{Name: "acme_account+key", Corrupted: true}}), "G2") {
		t.Error("G2 silent on corrupted bytes returned as data")
	}
	for _, ok := range []getRecord{
		{Name: "acme_account+key", Err: miss},                                      // genuine miss
		{Name: "demo.keyorix.com", Err: miss, RowPresent: true, ExpiredCert: true}, // documented expired-certificate miss
		{Name: "demo.keyorix.com", Err: errors.New("does not decrypt"), RowPresent: true, Corrupted: true},
		{Name: "acme_account+key", Err: errors.New("read"), Faulted: true},
	} {
		if v := judgeGets([]getRecord{ok}); len(v) != 0 {
			t.Errorf("G rules fired on a legitimate record %+v: %v", ok, v)
		}
	}
}

// TestACMECacheDeleteHostile_Control runs the pristine program: the order
// fails at the authorization, only challenge tokens are deleted, the account
// key and the certificate stay (the end-to-end form of the rules above).
func TestACMECacheDeleteHostile_Control(t *testing.T) {
	for name, p := range map[string]deleteProg{
		"tls-alpn-01":         {},
		"tls-alpn-and-http01": {http01: true},
		"no-account-yet":      {cold: true},
	} {
		t.Run(name, func(t *testing.T) {
			if v := runDeleteHostile(t, p); len(v) > 0 {
				t.Fatalf("%v", v)
			}
		})
	}
}
