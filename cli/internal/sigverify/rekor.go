package sigverify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// checkInclusionProof: the RFC 6962 audit path takes the entry's leaf hash to the proof's
// root hash at the proof's index and tree size.
func checkInclusionProof(st *state) *Error {
	p := st.entry.InclusionProof
	if p == nil {
		return fail(ReasonInclusionProof, nil, "transparency-log entry has no inclusion proof")
	}
	leaf := hashLeaf(st.entry.CanonicalizedBody)
	if err := verifyInclusion(p.LogIndex, p.TreeSize, leaf, p.Hashes, p.RootHash); err != nil {
		return fail(ReasonInclusionProof, err, "inclusion proof for entry %d in a tree of %d does not verify: %v", p.LogIndex, p.TreeSize, err)
	}
	return nil
}

func hashLeaf(data []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write(data)
	return h.Sum(nil)
}

func hashChildren(l, r []byte) []byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(l)
	h.Write(r)
	return h.Sum(nil)
}

// verifyInclusion is RFC 9162 §2.1.3.2.
func verifyInclusion(index, size int64, leaf []byte, path [][]byte, root []byte) error {
	if index < 0 || size <= 0 || index >= size {
		return fmt.Errorf("index %d outside a tree of size %d", index, size)
	}
	if len(root) != sha256.Size {
		return errors.New("root hash is not 32 bytes")
	}
	fn, sn := uint64(index), uint64(size-1)
	r := leaf
	for _, p := range path {
		if len(p) != sha256.Size {
			return errors.New("audit path hash is not 32 bytes")
		}
		if sn == 0 {
			return errors.New("audit path is longer than the tree is deep")
		}
		if fn&1 == 1 || fn == sn {
			r = hashChildren(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = hashChildren(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return errors.New("audit path is shorter than the tree is deep")
	}
	if !bytes.Equal(r, root) {
		return errors.New("computed root hash differs from the proof's root hash")
	}
	return nil
}

// checkCheckpoint: the checkpoint is a signed note whose every signature carries the
// Rekor log key's hint and verifies with that key (as Rekor's own client requires), and
// it commits to the inclusion proof's tree size and root hash.
func checkCheckpoint(st *state) *Error {
	lk, err := st.tlogKey()
	if err != nil {
		return err
	}
	p := st.entry.InclusionProof
	if p == nil || p.Checkpoint == nil || p.Checkpoint.Envelope == "" {
		return fail(ReasonCheckpoint, nil, "transparency-log entry has no signed checkpoint")
	}
	size, rootHash, cerr := verifyCheckpoint(p.Checkpoint.Envelope, lk.key)
	if cerr != nil {
		return fail(ReasonCheckpoint, cerr, "checkpoint of Rekor log %s does not verify: %v", lk.baseURL, cerr)
	}
	if size != p.TreeSize || !bytes.Equal(rootHash, p.RootHash) {
		return fail(ReasonCheckpoint, nil, "checkpoint is for a tree of %d with root %x, the inclusion proof for %d with root %x", size, rootHash, p.TreeSize, p.RootHash)
	}
	return nil
}

// verifyCheckpoint checks a C2SP signed note carrying a transparency-log checkpoint and
// returns the tree size and root hash it commits to.
func verifyCheckpoint(envelope string, key *ecdsa.PublicKey) (int64, []byte, error) {
	i := strings.Index(envelope, "\n\n")
	if i < 0 {
		return 0, nil, errors.New("no blank line between the note and its signatures")
	}
	note, sigBlock := envelope[:i+1], envelope[i+2:]
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return 0, nil, err
	}
	keyHash := sha256.Sum256(der)
	digest := sha256.Sum256([]byte(note))
	n := 0
	for line := range strings.SplitSeq(strings.TrimSuffix(sigBlock, "\n"), "\n") {
		rest, ok := strings.CutPrefix(line, "— ")
		if !ok {
			return 0, nil, fmt.Errorf("signature line %d does not start with an em dash", n+1)
		}
		sp := strings.LastIndexByte(rest, ' ')
		if sp <= 0 {
			return 0, nil, fmt.Errorf("signature line %d has no signer name", n+1)
		}
		sig, err := base64.StdEncoding.DecodeString(rest[sp+1:])
		if err != nil || len(sig) < 5 {
			return 0, nil, fmt.Errorf("signature line %d is not base64 of a key hint and a signature", n+1)
		}
		if !bytes.Equal(sig[:4], keyHash[:4]) {
			return 0, nil, fmt.Errorf("signature line %d is by another key (hint %x)", n+1, sig[:4])
		}
		if !ecdsa.VerifyASN1(key, digest[:], sig[4:]) {
			return 0, nil, fmt.Errorf("signature line %d does not verify", n+1)
		}
		n++
	}
	if n == 0 {
		return 0, nil, errors.New("no signature")
	}
	lines := strings.Split(strings.TrimSuffix(note, "\n"), "\n")
	if len(lines) < 3 || lines[0] == "" {
		return 0, nil, errors.New("checkpoint has no origin, tree size and root hash")
	}
	size, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil || size < 0 || strconv.FormatInt(size, 10) != lines[1] {
		return 0, nil, fmt.Errorf("checkpoint tree size %q is not a decimal number", lines[1])
	}
	rootHash, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil || len(rootHash) != sha256.Size {
		return 0, nil, errors.New("checkpoint root hash is not base64 of 32 bytes")
	}
	return size, rootHash, nil
}
