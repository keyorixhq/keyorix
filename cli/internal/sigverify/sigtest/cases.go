package sigtest

import (
	"crypto/x509"
	"time"
)

// Case is one row of the verdict table shared by sigverify's tests and the crosscheck
// module, so both verifiers see exactly the same bundles.
type Case struct {
	Name     string
	Options  Options
	Mutate   func(*Fixture) // breaks one field after building; nil for none
	Identity string         // required identity (default DefaultSAN)
	Issuer   string         // required issuer (default DefaultIssuer)

	// Reason is sigverify's refusal reason ("" = accepted).
	Reason string
	// Fails is the exact set of sigverify checks that refuse this bundle. Removing exactly
	// these checks makes sigverify accept it: the red proof that they are what stops it.
	Fails []string
	// SigstoreGoAccepts marks a deliberate difference: sigverify refuses a bundle that
	// sigstore-go accepts (sigverify is the stricter one; never the reverse).
	SigstoreGoAccepts bool
}

// Policy returns the required identity and issuer of c.
func (c Case) Policy() (identity, issuer string) {
	identity, issuer = c.Identity, c.Issuer
	if identity == "" {
		identity = DefaultSAN
	}
	if issuer == "" {
		issuer = DefaultIssuer
	}
	return identity, issuer
}

// Cases is the verdict table. The first block is the negative set the brief names; each
// fails exactly one check.
func Cases() []Case {
	return []Case{
		{Name: "valid release bundle"},
		{Name: "valid email identity", Options: Options{SANs: []string{"release@keyorix.test"}, EmailSAN: true},
			Identity: "release@keyorix.test"},
		{Name: "valid longer tree", Options: Options{TreeSize: 13, LeafIndex: 12}},

		{Name: "wrong SAN (older release tag)", Options: Options{SANs: []string{"https://github.com/keyorixhq/keyorix/.github/workflows/release.yml@refs/tags/v1.2.2"}},
			Reason: "wrong-identity", Fails: []string{"identity"}},
		{Name: "wrong issuer", Options: Options{Issuer: "https://token.actions.githubusercontent.com.evil.test"},
			Reason: "wrong-issuer", Fails: []string{"issuer"}},
		{Name: "certificate expired at integrated time", Options: Options{IntegratedAfter: 11 * time.Minute},
			Reason: "certificate-time", Fails: []string{"chain"}},
		{Name: "bad inclusion proof", Mutate: func(f *Fixture) { f.Bundle.VerificationMaterial.TlogEntries[0].InclusionProof.Hashes[0][0] ^= 1 },
			Reason: "bad-inclusion-proof", Fails: []string{"inclusion-proof"}},
		{Name: "bad checkpoint signature", Options: Options{CheckpointByOtherKey: true},
			Reason: "bad-checkpoint", Fails: []string{"checkpoint"}},
		{Name: "tampered checksums", Mutate: func(f *Fixture) { f.Artifact = append(append([]byte{}, f.Artifact...), "evil  x\n"...) },
			Reason: "artifact-mismatch", Fails: []string{"artifact"}},
		{Name: "missing SCT", Options: Options{NoSCT: true},
			Reason: "sct", Fails: []string{"sct"}},
		{Name: "wrong EKU", Options: Options{EKU: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
			Reason: "wrong-eku", Fails: []string{"chain"}},

		{Name: "SAN extends the required identity (no prefix match)", Options: Options{SANs: []string{DefaultSAN + "-rc1"}},
			Reason: "wrong-identity", Fails: []string{"identity"}},
		{Name: "required identity extends the SAN (no prefix match)", Identity: DefaultSAN + "1",
			Reason: "wrong-identity", Fails: []string{"identity"}},
		{Name: "identity differs only in case", Identity: "https://github.com/keyorixhq/keyorix/.github/workflows/release.yml@refs/tags/V1.2.3",
			Reason: "wrong-identity", Fails: []string{"identity"}},
		{Name: "issuer with trailing slash", Issuer: DefaultIssuer + "/",
			Reason: "wrong-issuer", Fails: []string{"issuer"}},
		{Name: "two SANs, first one required", Options: Options{SANs: []string{DefaultSAN, "https://evil.test/x"}},
			Reason: "wrong-identity", Fails: []string{"identity"}, SigstoreGoAccepts: true},
		{Name: "certificate not yet valid at integrated time", Options: Options{IntegratedAfter: -time.Minute},
			Reason: "certificate-time", Fails: []string{"chain"}},
		{Name: "SCT from a log the root does not hold", Options: Options{SCTFromUntrustedLog: true},
			Reason: "sct", Fails: []string{"sct"}},
		{Name: "issuer CA not in trusted root", Options: Options{UntrustedCA: true},
			Reason: "trusted-root-stale", Fails: []string{"chain", "sct"}},
		{Name: "CA not trusted at integrated time", Mutate: func(f *Fixture) {
			f.Root.CertificateAuthorities[0].ValidFor.Start = BaseTime.Add(2 * time.Minute)
		}, Reason: "certificate-chain", Fails: []string{"chain"}},
		{Name: "bad signature", Options: Options{SignWithOtherKey: true},
			Reason: "bad-signature", Fails: []string{"artifact"}},
		{Name: "Rekor entry records another signature", Options: Options{LogOtherSignature: true},
			Reason: "tlog-body-mismatch", Fails: []string{"tlog-body"}},
		{Name: "bad signed entry timestamp", Options: Options{SETByOtherKey: true},
			Reason: "bad-set", Fails: []string{"set"}},
		{Name: "missing signed entry timestamp", Mutate: func(f *Fixture) { f.Bundle.VerificationMaterial.TlogEntries[0].InclusionPromise = nil },
			Reason: "bad-set", Fails: []string{"set"}},
		{Name: "Rekor log key not valid at integrated time", Mutate: func(f *Fixture) {
			f.Root.Tlogs[0].PublicKey.ValidFor.Start = BaseTime.Add(2 * time.Minute)
		}, Reason: "bad-set", Fails: []string{"set"}},
		{Name: "missing inclusion proof", Mutate: func(f *Fixture) { f.Bundle.VerificationMaterial.TlogEntries[0].InclusionProof = nil },
			Reason: "bad-inclusion-proof", Fails: []string{"inclusion-proof", "checkpoint"}},
		{Name: "missing checkpoint", Mutate: func(f *Fixture) { f.Bundle.VerificationMaterial.TlogEntries[0].InclusionProof.Checkpoint = nil },
			Reason: "bad-checkpoint", Fails: []string{"checkpoint"}},
		{Name: "missing message digest", Mutate: func(f *Fixture) { f.Bundle.MessageSignature.MessageDigest = nil },
			Reason: "artifact-mismatch", Fails: []string{"artifact", "tlog-body"}},
		{Name: "no transparency-log entry", Mutate: func(f *Fixture) { f.Bundle.VerificationMaterial.TlogEntries = nil },
			Reason: "no-tlog-entry", Fails: []string{"tlog-entry", "set", "chain", "tlog-body", "inclusion-proof", "checkpoint"}},
		{Name: "Rekor log not in trusted root", Mutate: func(f *Fixture) { f.Root.Tlogs[0].LogID.KeyID = make([]byte, 32) },
			Reason: "trusted-root-stale", Fails: []string{"tlog-entry", "set", "checkpoint"}},
	}
}
