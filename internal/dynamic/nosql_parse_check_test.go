package dynamic

import (
	"bytes"
	"errors"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core/ports"
)

// TestCheckAdminDSNParses_RefusesWhatConnectRefuses pins the save-time check of the
// engines New returns (through Contain): the same shapes are refused with a
// fixed-reason *DSNParseError that holds no half of the canary, and well-formed DSNs,
// a mongodb+srv one included (no DNS lookup at save), pass.
func TestCheckAdminDSNParses_RefusesWhatConnectRefuses(t *testing.T) {
	checker := func(t *testing.T, backend string) ports.DynamicAdminDSNParseChecker {
		t.Helper()
		e, err := New(backend, false, false)
		if err != nil {
			t.Fatal(err)
		}
		c, ok := e.(ports.DynamicAdminDSNParseChecker)
		if !ok {
			t.Fatalf("New(%q) does not implement ports.DynamicAdminDSNParseChecker", backend)
		}
		return c
	}
	for _, c := range unparsableNoSQLDSNs {
		err := checker(t, c.backend).CheckAdminDSNParses(c.dsn)
		pe, ok := errors.AsType[*DSNParseError](err)
		if !ok {
			t.Errorf("%s: want a *DSNParseError, got %v", c.name, err)
			continue
		}
		if pe.Backend != c.backend || carriesLeakHalf(err.Error()) || strings.Contains(err.Error(), "db.example") {
			t.Errorf("%s: %q", c.name, err)
		}
	}
	for _, ok := range []struct{ backend, dsn string }{
		{"redis", "rediss://admin:s3cret@db.example:6380/0"},
		{"redis", "rediss://admin:a%2Fb@db.example:6380/0"},
		{"redis", "redis://admin:s3cret@db.example:6379/0"}, // no TLS: the transport check's to refuse, not this one
		{"mongodb", "mongodb://admin:s3cret@db.example:27017/admin?tls=true"},
		{"mongodb", "mongodb://admin:a%2Fb@a.example:27017,b.example:27017/admin?tls=true"},
		{"mongodb", "mongodb+srv://admin:s3cret@cluster.invalid/admin"},
	} {
		if err := checker(t, ok.backend).CheckAdminDSNParses(ok.dsn); err != nil {
			t.Errorf("%s: a well-formed admin_dsn is refused: %v", ok.dsn, err)
		}
	}
	// A local-file option is refused as connect refuses it, before ApplyURI reads the file.
	if err := checker(t, "mongodb").CheckAdminDSNParses("mongodb://admin:pw@db.example:27017/?tls=true&tlsCAFile=/etc/passwd"); err == nil {
		t.Error("a mongodb tlsCAFile option passed the parse check")
	}
	// Engines whose parsers are covered elsewhere answer nil through Contain.
	for _, backend := range []string{"postgres", "mysql"} {
		e, err := New(backend, false, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.(ports.DynamicAdminDSNParseChecker).CheckAdminDSNParses("not a dsn"); err != nil {
			t.Errorf("%s: Contain answered %v for an engine without the check", backend, err)
		}
	}
}

type panicParseEngine struct{ panicEngine }

func (panicParseEngine) CheckAdminDSNParses(string) error { panic("bad parse of " + panicDSN) }

// A driver panic while parsing refuses the save with fixed text.
func TestContain_CheckAdminDSNParsesPanicRefuses(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	err := Contain(panicParseEngine{}).(ports.DynamicAdminDSNParseChecker).CheckAdminDSNParses(panicDSN)
	if _, ok := errors.AsType[*DSNParseError](err); !ok {
		t.Fatalf("want a *DSNParseError, got %v", err)
	}
	if strings.Contains(err.Error(), "hunter2") || strings.Contains(logs.String(), "hunter2") {
		t.Fatalf("the panic text leaks: %v\n%s", err, logs.String())
	}
}
