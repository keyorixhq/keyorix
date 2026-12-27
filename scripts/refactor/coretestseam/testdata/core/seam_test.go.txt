package core

func newCore(s Storage) *KeyorixCore {
	return &KeyorixCore{storage: s, now: fixedNow}
}

func storageOnly(s Storage) *KeyorixCore { return &KeyorixCore{storage: s} }

func reads(c *KeyorixCore) Storage {
	_ = c.storage.Get()
	return (c).storage
}

func clock(c *KeyorixCore) Time { return c.now() }

func setClock(c, d *KeyorixCore) {
	c.now = func() Time { _ = d.storage.Get(); return d.now() }
}

func nestedLiteral(c *KeyorixCore) *KeyorixCore {
	return &KeyorixCore{now: c.now, storage: c.storage}
}

func leftAlone(c *KeyorixCore, s Storage) {
	c.storage = s
	p := &c.storage
	_ = p
	c.now, c.other = fixedNow, 1
	f := c.now
	_ = f
	_ = &KeyorixCore{storage: c.storage, other: 2}
	_ = KeyorixCore{storage: s}
}

func notKeyorixCore(o *Other) Time {
	_ = o.storage
	o.now = fixedNow
	_ = &Other{storage: nil}
	return o.now()
}
