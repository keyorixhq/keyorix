package auditverify

// anchor_dir.go: the anchor-directory reader (ADR-129 §5.1, §5.6) and
// AuthenticateAnchor. File-system only, so there is no database leg; the
// accept-loss tests in server/admin drive it on SQLite and PostgreSQL.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeTestBundle(t *testing.T, dir, name string, b *ExternalAnchorBundle) {
	t.Helper()
	data, err := json.Marshal(b)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o600))
}

func TestReadAnchorDir_ClassifiesEntries(t *testing.T) {
	dir := t.TempDir()
	writeTestBundle(t, dir, "b-anchor.json", &ExternalAnchorBundle{ChainedEvents: 5, HeadID: 5, HeadHash: "h", KeyVersion: "v1", Signature: "s"})
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a-garbage.json"), []byte("{"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "c-huge.json"), bytes.Repeat([]byte(" "), MaxAnchorFileBytes+1), 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "d-dir.json"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600))
	if runtime.GOOS != "windows" {
		require.NoError(t, syscall.Mkfifo(filepath.Join(dir, "e-fifo.json"), 0o600))
	}

	d, err := ReadAnchorDir(dir)
	require.NoError(t, err, "a FIFO must not block the read")
	assert.Equal(t, dir, d.Path)
	assert.Equal(t, 1, d.Ignored)
	got := map[string]string{}
	for _, f := range d.Files {
		got[filepath.Base(f.Path)] = f.Problem
	}
	assert.Equal(t, "does not parse as an export-checkpoint file", got["a-garbage.json"])
	assert.Empty(t, got["b-anchor.json"])
	assert.Contains(t, got["c-huge.json"], "larger than")
	assert.Equal(t, "not a regular file", got["d-dir.json"])
	if runtime.GOOS != "windows" {
		assert.Equal(t, "not a regular file", got["e-fifo.json"])
	}
	require.Equal(t, "b-anchor.json", filepath.Base(d.Files[1].Path), "name order")
	require.NotNil(t, d.Files[1].Bundle)
	assert.Equal(t, int64(5), d.Files[1].Bundle.ChainedEvents)
	assert.Len(t, d.Files[1].SHA256, 64)
}

func TestReadAnchorDir_MissingOrUnreadableRefusesNamingPath(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "gone")
	_, err := ReadAnchorDir(missing)
	require.Error(t, err)
	assert.Contains(t, err.Error(), missing)

	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	_, err = ReadAnchorDir(file)
	require.Error(t, err, "a file is not a directory")
	assert.Contains(t, err.Error(), file)

	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("mode bits do not deny reads here (root or windows)")
	}
	locked := t.TempDir()
	require.NoError(t, os.Chmod(locked, 0o000))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	_, err = ReadAnchorDir(locked)
	require.Error(t, err)
	assert.Contains(t, err.Error(), locked)

	withFile := t.TempDir()
	writeTestBundle(t, withFile, "anchor.json", &ExternalAnchorBundle{HeadHash: "h", Signature: "s"})
	p := filepath.Join(withFile, "anchor.json")
	require.NoError(t, os.Chmod(p, 0o000))
	_, err = ReadAnchorDir(withFile)
	require.Error(t, err, "an anchor that cannot be read is not treated as absent")
	assert.Contains(t, err.Error(), p)
}

// The read itself is bounded, not only the Stat before it: a file that grew
// past the cap after the Stat is read to MaxAnchorFileBytes+1 bytes, never
// whole, and readAnchorFile's length check reports it as too large.
func TestReadRegularFile_AnchorReadIsBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big.json")
	require.NoError(t, os.WriteFile(path, bytes.Repeat([]byte("x"), 4*MaxAnchorFileBytes), 0o600))
	data, err := readRegularFile("anchor file", path, MaxAnchorFileBytes+1)
	require.NoError(t, err)
	assert.Len(t, data, MaxAnchorFileBytes+1)
}

func TestReadAnchorDir_EmptyDirectoryIsNoAnchors(t *testing.T) {
	d, err := ReadAnchorDir(t.TempDir())
	require.NoError(t, err)
	assert.Empty(t, d.Files)
	assert.Zero(t, d.Ignored)
}

func TestAuthenticateAnchor_KeysAndBindings(t *testing.T) {
	cur, prev := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	bindings := []AnchorBinding{{}, {Seals: 1, Digest: strings.Repeat("a", 64)}}
	sign := func(key []byte, b AnchorBinding) *ExternalAnchorBundle {
		cp := &Checkpoint{ChainedEvents: 9, HeadID: 9, HeadHash: "h", KeyVersion: "k", Seals: b.Seals, SealDigest: b.Digest}
		return &ExternalAnchorBundle{ChainedEvents: 9, HeadID: 9, HeadHash: "h", KeyVersion: "k", Signature: SignCheckpoint(cp, key)}
	}

	k, b, ok := AuthenticateAnchor(sign(cur, bindings[1]), [][]byte{cur, prev}, bindings)
	assert.True(t, ok)
	assert.Equal(t, []int{0, 1}, []int{k, b})

	k, b, ok = AuthenticateAnchor(sign(prev, bindings[0]), [][]byte{cur, prev}, bindings)
	assert.True(t, ok, "an older key epoch authenticates with the previous key")
	assert.Equal(t, []int{1, 0}, []int{k, b})

	_, _, ok = AuthenticateAnchor(sign(cur, AnchorBinding{Seals: 2, Digest: "x"}), [][]byte{cur, prev}, bindings)
	assert.False(t, ok, "a seal list not offered does not authenticate")

	forged := sign(cur, bindings[0])
	forged.ChainedEvents++
	_, _, ok = AuthenticateAnchor(forged, [][]byte{cur}, bindings)
	assert.False(t, ok, "an altered count does not authenticate")

	_, _, ok = AuthenticateAnchor(sign(cur, bindings[0]), [][]byte{nil}, bindings)
	assert.False(t, ok, "an empty key authenticates nothing")

	// A refusal carries no index: -1 can never be read as key 0 / binding 0.
	k, b, ok = AuthenticateAnchor(forged, [][]byte{cur, prev}, bindings)
	assert.False(t, ok)
	assert.Equal(t, []int{-1, -1}, []int{k, b}, "a refusal returns no key and no binding")
}

// A file of exactly MaxAnchorFileBytes is still an anchor: the read limit is one
// byte above the cap, so the last byte is not cut off. The padding sits inside the
// JSON object (after the opening brace), so only the closing brace is at risk.
func TestReadAnchorDir_FileOfExactlyTheCapIsParsed(t *testing.T) {
	dir := t.TempDir()
	data, err := json.Marshal(&ExternalAnchorBundle{ChainedEvents: 5, HeadID: 5, HeadHash: "h", KeyVersion: "v1", Signature: "s"})
	require.NoError(t, err)
	require.Less(t, len(data), MaxAnchorFileBytes)
	padded := append([]byte("{"), bytes.Repeat([]byte(" "), MaxAnchorFileBytes-len(data))...)
	padded = append(padded, data[1:]...)
	require.Len(t, padded, MaxAnchorFileBytes)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "exact.json"), padded, 0o600))

	d, err := ReadAnchorDir(dir)
	require.NoError(t, err)
	require.Len(t, d.Files, 1)
	assert.Empty(t, d.Files[0].Problem, "a file at the cap is not too large and not truncated")
	require.NotNil(t, d.Files[0].Bundle)
	assert.Equal(t, int64(5), d.Files[0].Bundle.ChainedEvents)
}

// AnchorBindings lists every prefix of the seal records, oldest first, so
// the binding index AuthenticateAnchor returns is the anchor's seal count
// (admin restore compares it with the archive's).
func TestAnchorBindings_EveryPrefixOldestFirst(t *testing.T) {
	assert.Equal(t, []AnchorBinding{{}}, AnchorBindings(nil), "no seal records: the v1 binding only")

	recs, err := ParseSeals(repairLine(t, nil))
	require.NoError(t, err)
	require.Len(t, recs, 1)
	bindings := AnchorBindings(recs)
	assert.Equal(t, []AnchorBinding{{}, {Seals: 1, Digest: recs[0].Digest()}}, bindings)

	key := bytes.Repeat([]byte{3}, 32)
	cp := &Checkpoint{ChainedEvents: 4, HeadID: 6, HeadHash: "h", KeyVersion: "k", Seals: 1, SealDigest: recs[0].Digest()}
	b := &ExternalAnchorBundle{ChainedEvents: 4, HeadID: 6, HeadHash: "h", KeyVersion: "k", Signature: SignCheckpoint(cp, key)}
	_, k, ok := AuthenticateAnchor(b, [][]byte{key}, bindings)
	require.True(t, ok)
	assert.Equal(t, 1, bindings[k].Seals, "an anchor exported after the first seal authenticates under one seal")
	_, _, ok = AuthenticateAnchor(b, [][]byte{key}, AnchorBindings(nil))
	assert.False(t, ok, "and under no seal list of a trail without that seal")
}
