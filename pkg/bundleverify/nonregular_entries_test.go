package bundleverify

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// bundleWithExtraEntry returns a validly signed one-component bundle ("a") with hdr inserted
// between the signature and the component, plus a registry trusting its key.
func bundleWithExtraEntry(t *testing.T, hdr *tar.Header) ([]byte, *trust.KeyRegistry) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	src := srcDirWith(t, map[string]string{"a": "x"})
	m, err := BuildManifest(src, "v1.0.0", "k-nonreg", "", time.Unix(1_700_000_000, 0))
	require.NoError(t, err)
	sig, err := Sign(m, priv)
	require.NoError(t, err)
	manifestBytes, err := m.MarshalCanonical()
	require.NoError(t, err)

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	put := func(name string, body []byte) {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}))
		_, werr := tw.Write(body)
		require.NoError(t, werr)
	}
	put(manifestName, manifestBytes)
	put(sigName, sig)
	require.NoError(t, tw.WriteHeader(hdr))
	put("a", []byte("x"))
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())

	reg := trust.NewRegistry()
	require.NoError(t, reg.Add(trust.PurposeUpdate, "k-nonreg", pub))
	return buf.Bytes(), reg
}

// TestVerify_NonRegularEntriesRefused is Fable demo T4 (F-16) as a regression test: a signed
// bundle carrying any entry that is not a regular file listed in the manifest (symlink,
// hardlink, device, FIFO, an unlisted directory, a global header) is refused by verify and by
// import, and import stages nothing. Before F-16 these entries were skipped silently.
func TestVerify_NonRegularEntriesRefused(t *testing.T) {
	cases := map[string]*tar.Header{
		"symlink escaping":          {Name: "evil", Linkname: "../../outside", Typeflag: tar.TypeSymlink, Mode: 0o777},
		"symlink on a listed name":  {Name: "a", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink, Mode: 0o777},
		"hardlink":                  {Name: "hl", Linkname: "a", Typeflag: tar.TypeLink, Mode: 0o644},
		"character device":          {Name: "dev", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3, Mode: 0o644},
		"block device":              {Name: "blk", Typeflag: tar.TypeBlock, Devmajor: 8, Mode: 0o644},
		"fifo":                      {Name: "fifo", Typeflag: tar.TypeFifo, Mode: 0o644},
		"unlisted directory":        {Name: "charts/", Typeflag: tar.TypeDir, Mode: 0o755},
		"directory escaping":        {Name: "../../outside/", Typeflag: tar.TypeDir, Mode: 0o755},
		"global pax header":         {Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": "x"}},
		"directory named like file": {Name: "a/", Typeflag: tar.TypeDir, Mode: 0o755},
	}
	for name, hdr := range cases {
		t.Run(name, func(t *testing.T) {
			raw, reg := bundleWithExtraEntry(t, hdr)
			_, err := Verify(bytes.NewReader(raw), reg)
			require.Error(t, err, "verify must refuse a non-regular entry")
			require.Contains(t, err.Error(), "not a regular file")

			root := t.TempDir()
			dest := filepath.Join(root, "dest")
			_, err = Extract(bytes.NewReader(raw), reg, dest, "")
			require.Error(t, err, "import must refuse a non-regular entry")
			require.Contains(t, err.Error(), "not a regular file")
			entries, rerr := os.ReadDir(dest)
			if rerr == nil {
				for _, e := range entries {
					require.True(t, strings.HasPrefix(e.Name(), stageDirPrefix), "nothing may be staged, found %s", e.Name())
				}
			}
			_, serr := os.Lstat(filepath.Join(root, "outside"))
			require.True(t, os.IsNotExist(serr), "nothing may appear outside the destination")
		})
	}
}
