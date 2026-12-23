// trust.go ports `keyorix trust keygen` (docs/cli-split-inventory.md §2.6, PR 8) and adds
// `keyorix trust list`: local tooling for Keyorix's air-gap signing keys (ADR-062). Neither
// command talks to a server. keygen mints an ed25519 keypair locally and writes it to disk;
// the private key is the signing secret (kept offline, used by Keyorix to sign update
// bundles / licenses), the public key is committed to deploy/trust and embedded into release
// builds so a deployment can verify offline. list shows the public keys this binary embeds,
// or the ones in a deploy/trust key file, with their fingerprints and validity ends.
//
// The fingerprint, the key-id charset, the key line and the key-file parser come from
// pkg/trust (a public leaf package this module may import, INV-CLI-01), so keygen, list and
// the binary's own verifier share one definition. The secure-write guarantee is
// cli/internal/securefiles (CreateFileSync/WriteFile, a port of the main module's
// internal/securefiles); this module cannot import internal/securefiles (depguard).
package cmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/cli/internal/cliout"
	"github.com/keyorixhq/keyorix/cli/internal/regularfile"
	"github.com/keyorixhq/keyorix/cli/internal/securefiles"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

var trustCmd = &cobra.Command{
	Use:   "trust",
	Short: "Air-gap signing keys: generate a key pair, list the trusted public keys",
	Long: `Generate the Ed25519 key pairs Keyorix signs air-gapped update bundles and offline
licenses with, and list the public keys a binary or a deploy/trust key file trusts.

The private key never ships. A binary trusts only the public keys compiled into it at build
time (from deploy/trust/update.pub and license.pub); a build without them refuses every
bundle and license. "keyorix trust list" shows the keys this binary embeds, with their
SHA-256 fingerprints and validity ends.`,
}

func init() {
	trustCmd.AddCommand(trustKeygenCmd)
	trustCmd.AddCommand(trustListCmd)
	rootCmd.AddCommand(trustCmd)
}

const (
	trustPurposeUpdate  = "update"
	trustPurposeLicense = "license"

	// trustLdflagsPkg is the package that owns the updateKeysB64/licenseKeysB64 variables
	// (pkg/trust/keys.go). TestTrustKeygen_LdflagsPackageIsPkgTrust pins it to the real import
	// path, so a move of the package cannot leave keygen printing a flag that embeds nothing.
	trustLdflagsPkg = "github.com/keyorixhq/keyorix/pkg/trust"
)

// trustPurposeUse says what a key of each purpose signs and who verifies it.
var trustPurposeUse = map[string]string{
	trustPurposeUpdate:  "signs update bundles; verified by keyorix bundle verify / import",
	trustPurposeLicense: "signs license tokens; verified by keyorix license install / status and the server",
}

// trustNow is the clock for validity ends; tests replace it.
var trustNow = time.Now

var (
	trustKeygenPurpose    string
	trustKeygenKeyID      string
	trustKeygenDir        string
	trustKeygenForce      bool
	trustKeygenValidUntil string
	trustKeygenReplaces   string
)

var trustKeygenCmd = &cobra.Command{
	Use:   "keygen",
	Short: "Generate an ed25519 signing keypair (update or license)",
	Long: `Generate an Ed25519 signing key pair and print what the key ceremony needs: the
key's SHA-256 fingerprint (full, and a short grouped form for paper), its purpose, and the
exact line to commit to deploy/trust/<purpose>.pub, "<key-id>=<base64>@<valid-until>".

--valid-until is required: the last day (UTC) every binary built with the key trusts it.

An existing key pair at the target paths is never replaced silently. To replace it, pass
--force together with --replaces and the public key line of the pair being replaced (as
printed by keygen or "keyorix trust list"), so the old key is named, not guessed.`,
	SilenceUsage: true,
	RunE:         runTrustKeygen,
}

func runTrustKeygen(_ *cobra.Command, _ []string) error {
	purpose := strings.TrimSpace(trustKeygenPurpose)
	var ldVar string
	switch purpose {
	case trustPurposeUpdate:
		ldVar = "updateKeysB64"
	case trustPurposeLicense:
		ldVar = "licenseKeysB64"
	default:
		return usageErrorf("--purpose must be %q or %q", trustPurposeUpdate, trustPurposeLicense)
	}
	keyID := strings.TrimSpace(trustKeygenKeyID)
	if keyID == "" {
		return usageErrorf("--key-id is required (e.g. %s-2026)", purpose)
	}
	// The key-id also names the files below, so the charset keeps it inside --dir.
	if err := trust.CheckKeyID(keyID); err != nil {
		return usageErrorf("--key-id: %v", err)
	}
	if trustKeygenValidUntil == "" {
		return usageErrorf("--valid-until YYYY-MM-DD is required: the last day (UTC) the key is trusted")
	}
	validUntil, err := trust.ParseValidUntil(trustKeygenValidUntil)
	if err != nil {
		return usageErrorf("--valid-until: %v", err)
	}
	today := trustNow().UTC().Truncate(24 * time.Hour)
	if validUntil.Before(today) {
		return usageErrorf("--valid-until %s is before today (%s UTC): every binary would refuse the key",
			trustKeygenValidUntil, today.Format(time.DateOnly))
	}

	privPath := filepath.Join(trustKeygenDir, keyID+".private.pem")
	pubPath := filepath.Join(trustKeygenDir, keyID+".public.pem")

	// Refuse to clobber an existing keypair (in particular the offline private key). Check
	// BOTH paths before writing either one, so a refusal is a clean no-op rather than a
	// partial overwrite.
	exists, err := trustKeypairExists(privPath, pubPath)
	if err != nil {
		return err
	}
	switch {
	case exists && !trustKeygenForce:
		return fmt.Errorf("a key pair %q already exists in %s: refusing to overwrite a signing key; "+
			"to replace it, pass --force --replaces '<the old public key line>'", keyID, trustKeygenDir)
	case exists:
		if err := trustCheckReplaces(keyID, privPath, pubPath, trustKeygenReplaces); err != nil {
			return err
		}
	case trustKeygenReplaces != "":
		return usageErrorf("--replaces names a key pair, but there is none for %q in %s", keyID, trustKeygenDir)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("marshal public key: %w", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	// Both at 0600 -- the private key is a signing secret; the public key need not
	// be world-readable here (it is published separately). Without an existing pair, use
	// the O_EXCL create mode: it closes the TOCTOU window the check above cannot -- an
	// attacker who drops in a replacement file in the gap between that check and this
	// write no longer gets it silently truncated/replaced, they get the write refused (the
	// check above remains for a fast, clear error message in the non-race case; O_EXCL is
	// the actual enforcement). Replacing a named pair (--force --replaces) uses the
	// non-exclusive write instead. Sync'd since this is unrecoverable key material.
	writeKey := securefiles.CreateFileSync
	if exists {
		writeKey = func(dir, name string, data []byte, perm os.FileMode) error {
			return securefiles.WriteFile(dir, name, data, perm)
		}
	}
	// Replace mode is not an atomic pair swap. Private first on purpose: a crash between the
	// two writes leaves a new private key next to the OLD public key, so the old --replaces
	// line still matches and a rerun recovers. Public first would break that match.
	if err := writeKey(trustKeygenDir, keyID+".private.pem", privPEM, 0o600); err != nil {
		return fmt.Errorf("write private key: %w", err)
	}
	if err := writeKey(trustKeygenDir, keyID+".public.pem", pubPEM, 0o600); err != nil {
		return fmt.Errorf("write public key: %w", err)
	}

	key := trust.KeyInfo{Purpose: trust.Purpose(purpose), KeyID: keyID, PublicKey: pub, ValidUntil: validUntil}
	line := key.SpecLine()
	fmt.Printf("Generated %s signing keypair %q:\n", purpose, keyID)
	fmt.Printf("  purpose:     %s (%s)\n", purpose, trustPurposeUse[purpose])
	fmt.Printf("  private key: %s  (KEEP OFFLINE — never commit or ship)\n", privPath)
	fmt.Printf("  public key:  %s\n", pubPath)
	fmt.Printf("  valid until: %s (last day trusted, UTC)\n\n", validUntil.Format(time.DateOnly))
	fmt.Printf("Fingerprint (SHA-256 of the 32-byte public key):\n")
	fmt.Printf("  full:  %s\n", trust.Fingerprint(pub))
	fmt.Printf("  paper: %s\n\n", trust.FingerprintShort(pub))
	fmt.Printf("Line to commit in deploy/trust/%s.pub:\n", purpose)
	fmt.Printf("  %s\n\n", line)
	fmt.Printf("The same key for a one-off build without the file:\n")
	fmt.Printf("  -ldflags \"-X %s.%s=%s\"\n", trustLdflagsPkg, ldVar, line)
	return nil
}

// trustKeypairExists reports whether either file of the pair is present.
func trustKeypairExists(paths ...string) (bool, error) {
	found := false
	for _, p := range paths {
		if _, err := os.Lstat(p); err == nil {
			found = true
		} else if !errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("check %s: %w", p, err)
		}
	}
	return found, nil
}

// trustCheckReplaces refuses a --force replacement unless replaces is the key line of the
// public key in pubPath ("<key-id>=<base64>", a trailing "@YYYY-MM-DD" is ignored). A pair
// whose public half is missing cannot be named, so it is refused as well.
func trustCheckReplaces(keyID, privPath, pubPath, replaces string) error {
	if replaces == "" {
		return usageErrorf("--force replaces the key pair %q only together with --replaces '<the old public key line>' "+
			"(printed by keygen and by \"keyorix trust list\"), so the key being destroyed is named", keyID)
	}
	pemBytes, err := regularfile.ReadFile("public key", pubPath)
	if err != nil {
		return fmt.Errorf("cannot name the key being replaced: %w; move %s away by hand if it is really to be discarded", err, privPath)
	}
	blk, _ := pem.Decode(pemBytes)
	if blk == nil || blk.Type != "PUBLIC KEY" {
		return fmt.Errorf("cannot name the key being replaced: %s holds no PUBLIC KEY PEM block", pubPath)
	}
	parsed, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return fmt.Errorf("cannot name the key being replaced: %s: %w", pubPath, err)
	}
	oldPub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("cannot name the key being replaced: %s is not an Ed25519 public key", pubPath)
	}
	want := trust.KeyInfo{KeyID: keyID, PublicKey: oldPub}.SpecLine()
	got, _, _ := strings.Cut(strings.TrimSpace(replaces), "@")
	if got != want {
		return fmt.Errorf("--replaces does not match the existing public key %s (key-id %q, fingerprint %s): nothing was changed",
			pubPath, keyID, trust.Fingerprint(oldPub))
	}
	return nil
}

var trustListPurpose, trustListFormat string

var trustListCmd = &cobra.Command{
	Use:   "list [path]",
	Short: "List the trusted public keys: embedded in this binary, or in a deploy/trust key file",
	Long: `List trusted public keys with key-id, purpose, validity end, whether the key is past
it (by this machine's clock, UTC) and the SHA-256 fingerprint of the 32-byte public key.

Without an argument it lists the keys embedded in this binary at build time. With a path it
reads a deploy/trust key file (update.pub or license.pub; --purpose for another name) or a
directory holding them, with the same parser the binary uses for its embedded keys.

-o json|yaml prints one object per key (purpose, key_id, public_key, valid_until, expired,
fingerprint); a purpose without keys has no entry there.`,
	Args:         cobra.MaximumNArgs(1),
	SilenceUsage: true,
	RunE:         runTrustList,
}

func init() {
	trustKeygenCmd.Flags().StringVar(&trustKeygenPurpose, "purpose", "", "key purpose: update | license (required)")
	trustKeygenCmd.Flags().StringVar(&trustKeygenKeyID, "key-id", "", "key identifier, e.g. update-2026: a letter or digit, then up to 63 of A-Z a-z 0-9 . _ - (required)")
	trustKeygenCmd.Flags().StringVar(&trustKeygenDir, "dir", ".", "directory to write the keypair into")
	trustKeygenCmd.Flags().StringVar(&trustKeygenValidUntil, "valid-until", "", "last day (UTC) the key is trusted, YYYY-MM-DD (required)")
	trustKeygenCmd.Flags().BoolVar(&trustKeygenForce, "force", false, "replace an existing keypair at the target paths; needs --replaces")
	trustKeygenCmd.Flags().StringVar(&trustKeygenReplaces, "replaces", "", "with --force: the public key line <key-id>=<base64> of the pair being replaced")

	trustListCmd.Flags().StringVar(&trustListPurpose, "purpose", "", "purpose of a key file not named update.pub or license.pub: update | license")
	addOutputFlag(trustListCmd, &trustListFormat)
}

func runTrustList(_ *cobra.Command, args []string) error {
	if err := checkOutputFormat(trustListFormat); err != nil {
		return withExitCode(exitUsage, err)
	}
	now := trustNow()
	if len(args) == 0 {
		reg, err := trust.DefaultRegistry()
		if err != nil {
			return fmt.Errorf("load the keys embedded in this binary: %w", err)
		}
		rows := map[trust.Purpose][]trust.KeyInfo{}
		for _, p := range []trust.Purpose{trust.PurposeUpdate, trust.PurposeLicense} {
			rows[p] = reg.Keys(p)
		}
		return emitTrustKeys(now, rows, "Trusted keys embedded in this binary", "none embedded: this binary refuses every ")
	}

	path := args[0]
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("read trust keys: %w", err)
	}
	files := map[trust.Purpose]string{}
	if fi.IsDir() {
		if trustListPurpose != "" {
			return usageErrorf("--purpose applies to a key file, not to a directory")
		}
		for _, p := range []trust.Purpose{trust.PurposeUpdate, trust.PurposeLicense} {
			files[p] = filepath.Join(path, string(p)+".pub")
		}
	} else {
		p, err := trustFilePurpose(path, trustListPurpose)
		if err != nil {
			return err
		}
		files[p] = path
	}

	rows := map[trust.Purpose][]trust.KeyInfo{}
	for p, f := range files {
		data, err := regularfile.ReadFile("trust key file", f)
		if errors.Is(err, fs.ErrNotExist) && fi.IsDir() {
			rows[p] = nil
			continue
		}
		if err != nil {
			return fmt.Errorf("read trust keys: %w", err)
		}
		keys, err := trust.ParseKeyFile(p, data)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		rows[p] = keys
	}
	return emitTrustKeys(now, rows, "Trusted keys in "+path, "no key: a build from it refuses every ")
}

// trustKeyRow is one key in `trust list -o json|yaml`. ValidUntil is "" for a key without
// a validity end.
type trustKeyRow struct {
	Purpose     string `json:"purpose"`
	KeyID       string `json:"key_id"`
	PublicKey   string `json:"public_key"`
	ValidUntil  string `json:"valid_until"`
	Expired     bool   `json:"expired"`
	Fingerprint string `json:"fingerprint"`
}

// emitTrustKeys prints rows as the table (title, then printTrustKeys) or as json/yaml.
func emitTrustKeys(now time.Time, rows map[trust.Purpose][]trust.KeyInfo, title, empty string) error {
	var items []trustKeyRow
	for _, p := range []trust.Purpose{trust.PurposeUpdate, trust.PurposeLicense} {
		for _, k := range rows[p] {
			r := trustKeyRow{Purpose: string(p), KeyID: k.KeyID, PublicKey: trust.EncodePublicKeyBase64(k.PublicKey),
				Expired: k.Expired(now), Fingerprint: trust.Fingerprint(k.PublicKey)}
			if !k.ValidUntil.IsZero() {
				r.ValidUntil = k.ValidUntil.Format(time.DateOnly)
			}
			items = append(items, r)
		}
	}
	return emitList(trustListFormat, items, func() error {
		fmt.Printf("%s (today %s UTC):\n", title, now.UTC().Format(time.DateOnly))
		printTrustKeys(now, rows, empty)
		return nil
	})
}

// trustFilePurpose derives a key file's purpose from its name, or from --purpose.
func trustFilePurpose(path, flag string) (trust.Purpose, error) {
	var byName trust.Purpose
	switch filepath.Base(path) {
	case "update.pub":
		byName = trust.PurposeUpdate
	case "license.pub":
		byName = trust.PurposeLicense
	}
	switch {
	case flag == "" && byName == "":
		return "", usageErrorf("cannot tell the purpose of %s: pass --purpose update|license", path)
	case flag == "":
		return byName, nil
	case flag != trustPurposeUpdate && flag != trustPurposeLicense:
		return "", usageErrorf("--purpose must be %q or %q", trustPurposeUpdate, trustPurposeLicense)
	case byName != "" && string(byName) != flag:
		return "", usageErrorf("--purpose %s contradicts the file name %s", flag, filepath.Base(path))
	}
	return trust.Purpose(flag), nil
}

// printTrustKeys prints one row per key, update keys first; a purpose present in rows but
// without keys gets one row saying so (empty, followed by the artifact name).
func printTrustKeys(now time.Time, rows map[trust.Purpose][]trust.KeyInfo, empty string) {
	artifact := map[trust.Purpose]string{trust.PurposeUpdate: "update bundle", trust.PurposeLicense: "license"}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "PURPOSE\tKEY-ID\tVALID-UNTIL\tSTATUS\tFINGERPRINT (SHA-256)")
	for _, p := range []trust.Purpose{trust.PurposeUpdate, trust.PurposeLicense} {
		keys, ok := rows[p]
		if !ok {
			continue
		}
		if len(keys) == 0 {
			_, _ = fmt.Fprintf(tw, "%s\t-\t-\t-\t(%s%s)\n", p, empty, artifact[p])
			continue
		}
		for _, k := range keys {
			until, status := "-", "trusted, no end"
			if !k.ValidUntil.IsZero() {
				until, status = k.ValidUntil.Format(time.DateOnly), "trusted"
			}
			if k.Expired(now) {
				status = "EXPIRED (refused)"
			}
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p, cliout.SanitizeForTerminal(k.KeyID), until, status, trust.Fingerprint(k.PublicKey))
		}
	}
	_ = tw.Flush()
}
