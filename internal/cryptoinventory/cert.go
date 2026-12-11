package cryptoinventory

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/keyorixhq/keyorix/internal/secretenv"
)

// maxCertFileBytes bounds how much of a configured certificate file is read.
const maxCertFileBytes = 1 << 20

// LoadCertificateInfo parses the first CERTIFICATE block of a PEM file and returns
// its public metadata. Only CERTIFICATE blocks are ever decoded: a private key
// stored in the same file (a common combined-PEM layout) is skipped without being
// parsed, and errors never echo file content.
func LoadCertificateInfo(path string) (CertInfo, error) {
	infos, err := LoadCertificates(path, 1)
	if err != nil {
		return CertInfo{}, err
	}
	return infos[0], nil
}

// LoadCertificates parses up to limit CERTIFICATE blocks of a PEM file (a CA bundle
// holds several) with the same guarantees as LoadCertificateInfo: other block
// types are skipped unparsed and errors never echo file content. It fails when
// the file has no certificate or when any selected block is not valid X.509.
func LoadCertificates(path string, limit int) ([]CertInfo, error) {
	// Operator-configured certificate path (tls.cert_file, database ssl_root_cert /
	// sslcert). OpenRegular opens non-blocking and refuses a FIFO or device, so a
	// mis-pointed path cannot hang the inventory. Symlinks to a regular file are followed.
	f, _, err := secretenv.OpenRegular(path, 0)
	if err != nil {
		return nil, fmt.Errorf("open certificate: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxCertFileBytes))
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	return certificatesFromPEM(data, limit)
}

func certificatesFromPEM(data []byte, limit int) ([]CertInfo, error) {
	var out []CertInfo
	for len(out) < limit {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("certificate block is not a valid X.509 certificate")
		}
		out = append(out, certInfo(cert))
	}
	if len(out) == 0 {
		return nil, errors.New("no CERTIFICATE block found")
	}
	return out, nil
}

// DescribeCertificate returns the public metadata of an already parsed
// certificate, for a certificate that is held in memory rather than in a file
// (the leaf a listener serves).
func DescribeCertificate(c *x509.Certificate) CertInfo { return certInfo(c) }

// signatureAlgorithmName names the algorithm c was signed with. For a signature OID
// crypto/x509 does not know (UnknownSignatureAlgorithm, whose String() is the number
// "0") it names the OID the certificate declares, so the inventory and the CBOM's
// signatureAlgorithmRef keep describing what the certificate says instead of a bogus
// "0" (or, were the name empty, dropping the reference). An outer structure that does
// not parse as a certificate (not reachable for a parsed certificate) is "unknown".
func signatureAlgorithmName(c *x509.Certificate) string {
	if c.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return c.SignatureAlgorithm.String()
	}
	var outer struct {
		TBS    asn1.RawValue
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.Raw, &outer); err != nil || len(outer.SigAlg.Algorithm) == 0 {
		return "unknown"
	}
	return "unknown (OID " + outer.SigAlg.Algorithm.String() + ")"
}

func certInfo(c *x509.Certificate) CertInfo {
	ci := CertInfo{
		SubjectName:        c.Subject.String(),
		IssuerName:         c.Issuer.String(),
		SignatureAlgorithm: signatureAlgorithmName(c),
		NotBefore:          c.NotBefore.UTC(),
		NotAfter:           c.NotAfter.UTC(),
	}
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		ci.KeyAlgorithm, ci.KeySizeBits = fmt.Sprintf("RSA-%d", pub.N.BitLen()), pub.N.BitLen()
	case *ecdsa.PublicKey:
		ci.Curve = pub.Curve.Params().Name
		ci.KeyAlgorithm, ci.KeySizeBits = "ECDSA-"+strings.ReplaceAll(ci.Curve, "-", ""), pub.Curve.Params().BitSize
	case ed25519.PublicKey:
		ci.KeyAlgorithm, ci.KeySizeBits, ci.Curve = "Ed25519", 256, "Ed25519"
	default:
		ci.KeyAlgorithm = c.PublicKeyAlgorithm.String()
	}
	return ci
}
