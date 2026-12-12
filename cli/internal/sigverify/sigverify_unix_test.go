//go:build unix

package sigverify

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/sigverify/sigtest"
)

// An input path naming a FIFO is refused instead of blocking the command in open(2).
func TestVerifyRefusesFIFOs(t *testing.T) {
	f, err := sigtest.Build(sigtest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	ok := Options{ArtifactPath: write("checksums.txt", f.Artifact), BundlePath: write("b.json", f.BundleJSON()),
		TrustedRootPath: write("r.json", f.RootJSON()), Identity: sigtest.DefaultSAN, Issuer: sigtest.DefaultIssuer}
	for _, tc := range []struct {
		name string
		mod  func(*Options)
		want Reason
	}{
		{"artifact", func(o *Options) { o.ArtifactPath = fifo }, ReasonInput},
		{"trusted root", func(o *Options) { o.TrustedRootPath = fifo }, ReasonRootInvalid},
		{"bundle", func(o *Options) { o.BundlePath = fifo }, ReasonBundleInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := ok
			tc.mod(&o)
			_, err := Verify(o)
			var ve *Error
			if !errors.As(err, &ve) || ve.Reason != tc.want {
				t.Fatalf("err = %v, want reason %s", err, tc.want)
			}
		})
	}
}
