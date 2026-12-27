// Package core is the coretestseam selftest fixture: a KeyorixCore with the two
// unexported fields the tool rewrites, and Other with the same field names to
// prove that only KeyorixCore selectors are touched.
package core

type Time int64

type Storage interface{ Get() int }

func fixedNow() Time { return 42 }

type KeyorixCore struct {
	storage Storage
	now     func() Time
	other   int
}

func (c *KeyorixCore) StorageForTesting() Storage { return c.storage }

func (c *KeyorixCore) EffectiveNow() Time { return c.now() }

func (c *KeyorixCore) SetClockForTesting(now func() Time) { c.now = now }

type Other struct {
	storage Storage
	now     func() Time
}
