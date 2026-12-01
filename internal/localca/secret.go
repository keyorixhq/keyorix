package localca

import "fmt"

const redacted = "[redacted]"

// Secret is a passphrase that prints as "[redacted]" under every fmt verb, as
// text and as JSON, so a parameter struct that is logged, dumped in an error or
// marshalled by mistake does not leak it. It converts to []byte for the
// functions that need the bytes.
type Secret []byte

func (Secret) String() string               { return redacted }
func (Secret) GoString() string             { return redacted }
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }
func (Secret) Format(f fmt.State, _ rune)   { _, _ = f.Write([]byte(redacted)) }
