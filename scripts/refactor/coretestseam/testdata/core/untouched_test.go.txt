package core

func usesOnlyExported(c *KeyorixCore) Time {
	_ = c.StorageForTesting()
	return c.EffectiveNow()
}
