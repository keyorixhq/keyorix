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

// The types that hold private keys print as a fixed marker under every fmt verb.
// Without this, fmt walks unexported fields by reflection and %v, %s or %#v of a
// RootKey value would print its scalar. Value receivers, so a copy (`*k`) is
// covered as well as a pointer.

// Format implements fmt.Formatter.
func (RootKey) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("localca.RootKey" + redacted)) }

// Format implements fmt.Formatter.
func (Issuer) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("localca.Issuer" + redacted)) }

// Format implements fmt.Formatter.
func (Leaf) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("localca.Leaf" + redacted)) }
