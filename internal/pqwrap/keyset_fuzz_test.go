package pqwrap

import (
	"bytes"
	"crypto/hmac"
	"testing"
)

// FuzzOpenKeyFile feeds arbitrary bytes to the key-file reader the server
// boots through. Oracles: no panic; a detected format never disagrees with
// what OpenKeyFile reports on success; a successful open always yields the
// one DEK sealed under the fuzz KEK (nobody without the KEK can make the
// reader accept a different DEK); and the escrow path never panics.
//
// Every worker seals its own genuine keyset (the randomness differs), but
// all of them share the KEK and DEK, so a genuine keyset from any worker
// opens in every other one to the same DEK and the oracle stays consistent.
func FuzzOpenKeyFile(f *testing.F) {
	kek, dek, id := tKEK("fuzz"), tDEK("fuzz"), tKEKID("fuzz")
	privs, pubs := tRecipients(f, "fuzz-a")
	ks := mustSeal(f, dek, kek, id, pubs)
	legacy, err := SealLegacy(dek, kek)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(ks)
	f.Add(mustSeal(f, dek, kek, id, nil))
	f.Add(legacy)
	f.Add(ks[:tKeysetHeaderSize])
	f.Add([]byte("KXKS"))
	f.Add([]byte{})
	// Single-byte damage: every header byte (KCV, version, counts, KEK id), then
	// every 16th byte of the rest. Each must be refused, or still open the same
	// DEK with the MAC and KCV genuinely holding (checked below).
	for _, blob := range [][]byte{ks, legacy} {
		for i := range blob {
			if i < tKeysetHeaderSize || i%16 == 0 || i >= len(blob)-2 {
				d := bytes.Clone(blob)
				d[i] ^= 0x01
				f.Add(d)
			}
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		detected := DetectFormat(data)
		got, format, err := OpenKeyFile(data, kek)
		if err == nil {
			if format != detected {
				t.Fatalf("OpenKeyFile said %v, DetectFormat %v", format, detected)
			}
			if !bytes.Equal(got.DEK, dek) {
				t.Fatalf("reader accepted a key file yielding a foreign DEK: %x", data)
			}
			if format == FormatKeysetV1 {
				// Independent of OpenKeyset's own checks: an accepted keyset has a
				// MAC that verifies under the KEK and a KCV that matches its DEK.
				p, perr := parseKeyset(data)
				if perr != nil {
					t.Fatalf("accepted a keyset that does not parse: %v", perr)
				}
				if mac, merr := keysetMAC(kek, p.signed); merr != nil || !hmac.Equal(mac, p.mac) {
					t.Fatalf("accepted a keyset whose MAC does not verify: %x", data)
				}
				if sum, kerr := kcv(got.DEK); kerr != nil || !hmac.Equal(sum, p.header[offKSKCV:offKSKCV+kcvSize]) {
					t.Fatalf("accepted a keyset whose KCV does not match its DEK: %x", data)
				}
			}
		}
		_, _ = UnwrapRecipientSlot(data, 1, privs[0])
	})
}
