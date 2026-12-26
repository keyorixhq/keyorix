// Command trustfp prints "<purpose> <key-id> <fingerprint>" for every key of the trust key specs
// it is given, one per line, for scripts/release/trust-fingerprints.sh (TRUST-FP-CHECK-1).
//
//	go run ./scripts/release/trustfp PURPOSE SPEC [PURPOSE SPEC ...]
//
// PURPOSE is update or license. SPEC is the comma-separated "keyID=base64[@YYYY-MM-DD]" list the
// Makefile embeds (TRUST_UPDATE_KEYS, TRUST_LICENSE_KEYS); an empty SPEC holds no key. The
// fingerprint is pkg/trust.Fingerprint (SHA-256 of the raw 32-byte public key, 64 lowercase hex
// digits), the one `keyorix trust keygen` and `keyorix trust list` print; this command has no
// digest of its own. Each SPEC is read by pkg/trust.ParseKeyFile, one entry per line, so an entry
// the binary would refuse is an error here too.
//
// Exit: 0 printed (possibly nothing) | 2 usage error or a refused entry.
package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

func main() {
	if err := run(os.Stdout, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "trustfp: %v\n", err)
		os.Exit(2)
	}
}

func run(w io.Writer, args []string) error {
	if len(args) == 0 || len(args)%2 != 0 {
		return fmt.Errorf("usage: trustfp PURPOSE SPEC [PURPOSE SPEC ...]")
	}
	var out strings.Builder
	for i := 0; i < len(args); i += 2 {
		purpose := trust.Purpose(args[i])
		if purpose != trust.PurposeUpdate && purpose != trust.PurposeLicense {
			return fmt.Errorf("purpose %q: want update or license", args[i])
		}
		keys, err := trust.ParseKeyFile(purpose, []byte(strings.ReplaceAll(args[i+1], ",", "\n")))
		if err != nil {
			return fmt.Errorf("%s keys: entry %s", purpose, strings.TrimPrefix(err.Error(), "line "))
		}
		for _, k := range keys {
			fmt.Fprintf(&out, "%s %s %s\n", k.Purpose, k.KeyID, trust.Fingerprint(k.PublicKey))
		}
	}
	_, err := io.WriteString(w, out.String())
	return err
}
