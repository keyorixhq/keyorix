package credstore

import (
	"path/filepath"
	"testing"
)

// ADR-126 2.4: logout keeps a CA pinned by `keyorix login --ca-fingerprint`. Dropping the
// fingerprint would turn the pin into a plain CA file, and a later CA change would then be
// reported as an ordinary untrusted certificate instead of "the server's CA changed".
func TestForgetSession_KeepsCAPin(t *testing.T) {
	s := NewFileStore(filepath.Join(t.TempDir(), "keyorix", "credentials.yaml"))
	pinned := Credentials{ServerURL: "https://k.example", Token: "tok", CAFile: "/cfg/pinned.pem", CAFingerprint: "SHA256:AB"}
	if err := s.Save(pinned); err != nil {
		t.Fatal(err)
	}
	if err := s.ForgetSession(); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got != (Credentials{ServerURL: pinned.ServerURL, CAFile: pinned.CAFile, CAFingerprint: pinned.CAFingerprint}) {
		t.Fatalf("Load after logout = %+v, want server_url, ca_file and ca_fingerprint kept", got)
	}
}
