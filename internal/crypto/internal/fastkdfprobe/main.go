// Command fastkdfprobe prints crypto.KEKIterations(). It exists only for
// TestFastKDFTagRefusesNonTestBinary, which builds it with and without the
// fuzz-only fast-KDF build tag: built with the tag it must refuse to start, built
// without it it must print the production work factor.
package main

import (
	"fmt"

	"github.com/keyorixhq/keyorix/internal/crypto"
)

func main() {
	fmt.Println(crypto.KEKIterations())
}
