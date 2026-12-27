package core

func bareCoreForTest(s Storage, now func() Time) *KeyorixCore {
	c := &KeyorixCore{storage: s, now: fixedNow}
	if now != nil {
		c.SetClockForTesting(now)
	}
	return c
}
