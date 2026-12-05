package privateca

import (
	"context"
	"errors"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/localca"
)

// PlanReissue re-creates the active CA's issuer from its root key export
// (decrypted with passphrase): the root, and so every client's trust, stays;
// the old issuer key is replaced. The export must belong to the active root.
func PlanReissue(ctx context.Context, d RotateDeps, export []byte, passphrase localca.Secret) (*Plan, error) {
	cur, pen, err := rows(ctx, d.Store)
	if err != nil {
		return nil, err
	}
	root, err := localca.OpenRootKeyExport(export, passphrase, cur.RootCertDER)
	if err != nil {
		return nil, err
	}
	iss, err := localca.ReissueIssuer(root, localca.VerifyOptions{Names: cur.Names, Now: d.Now, BuildDate: d.BuildDate})
	if err != nil {
		return nil, fmt.Errorf("the issuer could not be re-created: %w", err)
	}
	if err := trialLeaf(iss, d); err != nil {
		return nil, err
	}
	nr := *cur
	nr.IssuerCertDER, nr.CreatedAudited = iss.CertDER(), true
	if nr.IssuerKeySealed, err = iss.Seal(d.Sealer, aad(&nr)); err != nil {
		return nil, fmt.Errorf("the new issuer key could not be encrypted: %w", err)
	}
	return &Plan{Current: cur, Pending: pen, New: &nr, del: []*CARow{cur}}, nil
}

// ReadRootKeyPassphrase returns the root-key passphrase from the same sources
// the first start uses (KEYORIX_CA_ROOT_KEY_PASSPHRASE or its _FILE form, or
// root_key_passphrase_file), never from an argument. The caller wipes it.
func ReadRootKeyPassphrase(pc config.PrivateCAConfig) (localca.Secret, error) {
	p, err := readPassphrase(pc)
	if errors.Is(err, errNoPassphrase) {
		return nil, fmt.Errorf("%w: set %s (or %s), or root_key_passphrase_file", err, PassphraseEnv, PassphraseFileEnv)
	}
	return p, err
}
