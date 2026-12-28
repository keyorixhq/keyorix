package store

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"testing"
	"testing/synctest"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/synctestfuzz"
)

// Virtual-time model check of secretMetadataCache (SYNCTEST-HARNESS-1 follow-up):
// the bound on how long an entry, ciphertext included, can be served or stay
// resident (secretMetaCacheTTL, the sweep timer) and on how many a map holds
// (the cap). The cache is built by newSecretMetadataCache with its production
// clock (time.Now), TTL, sweep interval and timer; the schedule runs inside a
// testing/synctest bubble, so those are the bubble's and the 5 minute TTL costs
// no real time. Only the cap is lowered, so it is reachable with a few keys.
//
// After every step, against a model that records what was stored and when:
//
//   - served: a get returns the entry stored last for that key, with its own
//     generation and ciphertext, while its age is under the TTL (live at
//     TTL-1ns), and misses at an age of exactly the TTL;
//   - nothing is lost early: every live entry the model stored is still held,
//     except the one a full map drops for a new key;
//   - nothing is invented: every held entry is exactly what the model stored
//     (no stale generation, no resurrected entry after an evict);
//   - resident bound: no entry older than TTL + secretMetaCacheSweepInterval is
//     still held, whether or not anyone read it;
//   - cap: a map never holds more than the cap; a store of a new key into a full
//     map drops exactly one other entry and keeps the new one; an overwrite
//     drops none;
//   - an evictSecrets call removes the secret from all three maps, and a fill
//     whose token predates it is refused.
//
// The planted-defect tests change one bound on the cache the test itself builds
// (TTL 1 ns more or less, no sweep timer, a slow sweep, a cap one larger) and
// require the check to fail; production code is not edited.

const (
	smOpSet       = iota // arg: kind and id (smArg)
	smOpGet              // arg: kind and id
	smOpEvict            // arg: id; evictSecrets
	smOpStaleFill        // arg: kind and id; token, evictSecrets, set at the old token
	smOpIdle
	smOpCount

	smMaxSteps = 32
	smIDs      = 6
	smMaxKeys  = 4 // below smIDs, so cap eviction is reachable
	smKinds    = 3 // node, version, schedule
)

const smTTL, smSweep = secretMetaCacheTTL, secretMetaCacheSweepInterval

var smAdvances = []time.Duration{
	0,
	time.Nanosecond,
	30 * time.Second,
	time.Minute,
	smTTL - time.Nanosecond,
	smTTL,
	smTTL + time.Nanosecond,
	smTTL + smSweep - time.Nanosecond,
	smTTL + smSweep,
	2 * smTTL,
}

const smAdvZero, smAdvTick, smAdv30s, smAdvMin, smAdvTTLMinus, smAdvTTL, smAdvTTLPlus, smAdvResidentMinus, smAdvResident, smAdv2TTL = 0, 1, 2, 3, 4, 5, 6, 7, 8, 9

func smArg(kind, id int) byte { return byte(kind + smKinds*(id-1)) }

type smRec struct {
	gen int
	at  time.Time
}

type smRun struct {
	c    *secretMetadataCache
	recs [smKinds]map[uint]smRec
	next int
}

func smCT(gen int) []byte { return []byte(fmt.Sprintf("ciphertext-%d", gen)) }

// snapshot reads what a map holds, without touching expiry.
func (r *smRun) snapshot(kind int) map[uint]smRec {
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	out := map[uint]smRec{}
	switch kind {
	case 0:
		for id, e := range r.c.nodes {
			out[id] = smRec{int(e.generation.cacheEpoch), e.storedAt}
		}
	case 1:
		for id, e := range r.c.versions {
			gen := int(e.generation.cacheEpoch)
			if e.latestVersion == nil || !bytes.Equal(e.latestVersion.EncryptedValue, smCT(gen)) {
				gen = -gen // the ciphertext does not belong to the generation: the model will not match it
			}
			out[id] = smRec{gen, e.storedAt}
		}
	case 2:
		for id, e := range r.c.schedules {
			out[id] = smRec{int(e.generation.id), e.storedAt}
		}
	}
	return out
}

func (r *smRun) store(kind int, id uint, tok cacheToken, useTok bool) int {
	r.next++
	gen := r.next
	c := r.c
	if !useTok {
		tok = c.token()
	}
	switch kind {
	case 0:
		c.setNodeAt(tok, id, nodeGeneration{cacheEpoch: int64(gen)}, &models.SecretNode{})
	case 1:
		c.setVersionAt(tok, id, versionsGeneration{cacheEpoch: int64(gen)}, &models.SecretVersion{EncryptedValue: smCT(gen)})
	case 2:
		c.setScheduleAt(tok, id, secretScheduleCacheEntry{generation: scheduleGeneration{id: uint(gen)}, schedule: &models.SecretAccessSchedule{}})
	}
	return gen
}

// get returns the generation a hit carries.
func (r *smRun) get(kind int, id uint) (gen int, ok bool) {
	switch kind {
	case 0:
		e, ok := r.c.getNode(id)
		return int(e.generation.cacheEpoch), ok
	case 1:
		e, ok := r.c.getVersion(id)
		gen = int(e.generation.cacheEpoch)
		if ok && (e.latestVersion == nil || !bytes.Equal(e.latestVersion.EncryptedValue, smCT(gen))) {
			return -gen, true
		}
		return gen, ok
	default:
		e, ok := r.c.getSchedule(id)
		return int(e.generation.id), ok
	}
}

// smRunSchedule runs one schedule against a fresh cache and returns the first
// violation. It must run inside a bubble. plant, when non-nil, changes the
// cache before the schedule starts; the real runs pass nil.
func smRunSchedule(steps []synctestfuzz.Step, plant func(*secretMetadataCache)) error {
	c := newSecretMetadataCache()
	c.maxEntries = smMaxKeys
	if plant != nil {
		plant(c)
	}
	r := &smRun{c: c}
	for k := range r.recs {
		r.recs[k] = map[uint]smRec{}
	}
	names := [smKinds]string{"node", "version", "schedule"}

	// reconcile compares the held entries with the model's and drops the model's
	// records of entries the cache no longer holds (after checking each was
	// allowed to go).
	reconcile := func(si int) error {
		now := time.Now()
		for k := range smKinds {
			held := r.snapshot(k)
			if len(held) > smMaxKeys {
				return fmt.Errorf("step %d: %s map holds %d entries, above the cap %d", si, names[k], len(held), smMaxKeys)
			}
			for id, h := range held {
				m, ok := r.recs[k][id]
				if !ok || m != h {
					return fmt.Errorf("step %d: %s %d is held as %+v, but the model stored %+v (present %v): a stale or invented entry", si, names[k], id, h, m, ok)
				}
				if age := now.Sub(h.at); age > smTTL+smSweep {
					return fmt.Errorf("step %d: %s %d is still held at age %s, past TTL %s + sweep %s: the resident bound is broken", si, names[k], id, age, smTTL, smSweep)
				}
			}
			for id, m := range r.recs[k] {
				if _, ok := held[id]; ok {
					continue
				}
				if age := now.Sub(m.at); age < smTTL {
					return fmt.Errorf("step %d: %s %d stored %s ago (under the TTL) is gone without an evict or cap drop", si, names[k], id, age)
				}
				delete(r.recs[k], id)
			}
		}
		return nil
	}

	for si, s := range steps {
		kind, id := int(s.Arg)%smKinds, uint(int(s.Arg)/smKinds%smIDs+1)
		switch s.Op {
		case smOpSet:
			pre := r.snapshot(kind)
			_, existed := pre[id]
			gen := r.store(kind, id, 0, false)
			now := time.Now()
			post := r.snapshot(kind)
			if post[id] != (smRec{gen, now}) {
				return fmt.Errorf("step %d: set of %s %d: held %+v, want gen %d stored at %s", si, names[kind], id, post[id], gen, now.UTC())
			}
			dropped := 0
			for k, p := range pre {
				if k == id {
					continue
				}
				if q, ok := post[k]; !ok {
					dropped++
					delete(r.recs[kind], k)
				} else if q != p {
					return fmt.Errorf("step %d: set of %s %d changed the unrelated entry %d: %+v -> %+v", si, names[kind], id, k, p, q)
				}
			}
			wantDropped := 0
			if !existed && len(pre) >= smMaxKeys {
				wantDropped = len(pre) + 1 - smMaxKeys
			}
			if dropped != wantDropped {
				return fmt.Errorf("step %d: set of %s %d into %d held (existed %v, cap %d) dropped %d other entries, want %d", si, names[kind], id, len(pre), existed, smMaxKeys, dropped, wantDropped)
			}
			r.recs[kind][id] = smRec{gen, now}
		case smOpGet:
			gen, ok := r.get(kind, id)
			m, has := r.recs[kind][id]
			wantHit := has && time.Since(m.at) < smTTL
			// A model record can outlive the cache's entry only through a cap drop
			// already removed from the model, so a live record must hit.
			if ok != wantHit || (ok && gen != m.gen) {
				return fmt.Errorf("step %d: get %s %d: hit=%v gen=%d; model: stored=%v %+v age %s (TTL %s)", si, names[kind], id, ok, gen, has, m, time.Since(m.at), smTTL)
			}
			if !wantHit {
				delete(r.recs[kind], id)
			}
		case smOpEvict:
			r.c.evictSecrets([]uint{id})
			for k := range smKinds {
				delete(r.recs[k], id)
			}
		case smOpStaleFill:
			tok := r.c.token()
			r.c.evictSecrets([]uint{id})
			for k := range smKinds {
				delete(r.recs[k], id)
			}
			r.store(kind, id, tok, true)
			if _, ok := r.snapshot(kind)[id]; ok {
				return fmt.Errorf("step %d: a %s fill with a token older than an evict was published", si, names[kind])
			}
		case smOpIdle:
		}
		time.Sleep(s.Advance)
		synctest.Wait()
		if err := reconcile(si); err != nil {
			return err
		}
	}
	// Whatever the schedule left, an unread cache empties by itself: after the
	// resident bound plus one sweep no entry is held and no timer is left (the
	// bubble refuses to end with the sweep timer still pending).
	time.Sleep(smTTL + 2*smSweep)
	synctest.Wait()
	for k := range smKinds {
		if held := r.snapshot(k); len(held) != 0 {
			return fmt.Errorf("end: %s map still holds %d entries after the resident bound", names[k], len(held))
		}
	}
	return nil
}

func smSteps(data []byte) []synctestfuzz.Step {
	return synctestfuzz.Decode(data, smOpCount, smMaxSteps, smAdvances)
}

func smSeeds() [][]byte {
	const node, version, schedule = 0, 1, 2
	var seeds [][]byte
	// TTL boundary, per kind: live at TTL-1ns, gone at TTL.
	for kind := range smKinds {
		seeds = append(seeds, synctestfuzz.Seed(
			[3]byte{smOpSet, smArg(kind, 1), smAdvTTLMinus},
			[3]byte{smOpGet, smArg(kind, 1), smAdvTick},
			[3]byte{smOpGet, smArg(kind, 1), smAdvZero},
		))
	}
	return append(seeds,
		// A hit does not refresh the entry: still gone at TTL after a read at TTL-1ns.
		synctestfuzz.Seed([3]byte{smOpSet, smArg(version, 1), smAdvTTLMinus}, [3]byte{smOpGet, smArg(version, 1), smAdvTick}, [3]byte{smOpGet, smArg(version, 1), smAdvZero}, [3]byte{smOpGet, smArg(version, 1), smAdvZero}),
		// An overwrite restarts the age: the second store is live for its own TTL.
		synctestfuzz.Seed([3]byte{smOpSet, smArg(version, 1), smAdvTTLMinus}, [3]byte{smOpSet, smArg(version, 1), smAdvTTLMinus}, [3]byte{smOpGet, smArg(version, 1), smAdvTick}, [3]byte{smOpGet, smArg(version, 1), smAdvZero}),
		// Never read: the sweep drops it, within TTL + sweep interval.
		synctestfuzz.Seed([3]byte{smOpSet, smArg(version, 1), smAdvResidentMinus}, [3]byte{smOpIdle, 0, smAdvTick}, [3]byte{smOpIdle, 0, smAdv2TTL}),
		synctestfuzz.Seed([3]byte{smOpSet, smArg(node, 1), smAdv30s}, [3]byte{smOpSet, smArg(version, 2), smAdvTTLMinus}, [3]byte{smOpSet, smArg(schedule, 3), smAdvResident}, [3]byte{smOpIdle, 0, smAdvZero}),
		// Cap: six keys into a map of four, then an overwrite at the cap drops nothing.
		synctestfuzz.Seed([3]byte{smOpSet, smArg(version, 1), smAdvZero}, [3]byte{smOpSet, smArg(version, 2), smAdvZero}, [3]byte{smOpSet, smArg(version, 3), smAdvZero}, [3]byte{smOpSet, smArg(version, 4), smAdvZero}, [3]byte{smOpSet, smArg(version, 5), smAdvZero}, [3]byte{smOpSet, smArg(version, 6), smAdvZero}, [3]byte{smOpSet, smArg(version, 6), smAdvZero}),
		synctestfuzz.Seed([3]byte{smOpSet, smArg(node, 1), smAdvTick}, [3]byte{smOpSet, smArg(node, 2), smAdvTick}, [3]byte{smOpSet, smArg(node, 3), smAdvTick}, [3]byte{smOpSet, smArg(node, 4), smAdvTick}, [3]byte{smOpSet, smArg(node, 2), smAdvZero}, [3]byte{smOpSet, smArg(node, 5), smAdvZero}, [3]byte{smOpGet, smArg(node, 5), smAdvZero}),
		// An expired resident entry can be the one a full map drops.
		synctestfuzz.Seed([3]byte{smOpSet, smArg(schedule, 1), smAdvZero}, [3]byte{smOpSet, smArg(schedule, 2), smAdvZero}, [3]byte{smOpSet, smArg(schedule, 3), smAdvZero}, [3]byte{smOpSet, smArg(schedule, 4), smAdvTTLPlus}, [3]byte{smOpSet, smArg(schedule, 5), smAdvZero}),
		// Evict: gone from all three maps, and an older fill cannot bring it back.
		synctestfuzz.Seed([3]byte{smOpSet, smArg(node, 1), smAdvZero}, [3]byte{smOpSet, smArg(version, 1), smAdvZero}, [3]byte{smOpSet, smArg(schedule, 1), smAdvZero}, [3]byte{smOpEvict, 1, smAdvTick}, [3]byte{smOpGet, smArg(version, 1), smAdvZero}, [3]byte{smOpStaleFill, smArg(version, 1), smAdvZero}, [3]byte{smOpSet, smArg(version, 1), smAdvZero}, [3]byte{smOpGet, smArg(version, 1), smAdvZero}),
	)
}

func smRandomSchedules(n int) [][]byte {
	r := rand.New(rand.NewPCG(0x7365, 0x6372))
	out := make([][]byte, n)
	for i := range out {
		b := make([]byte, 3*smMaxSteps)
		for j := range b {
			b[j] = byte(r.IntN(256))
		}
		out[i] = b
	}
	return out
}

func smRunAll(t *testing.T, inputs [][]byte, plant func(*secretMetadataCache)) (caught int, first error) {
	t.Helper()
	for _, in := range inputs {
		steps := smSteps(in)
		var err error
		synctestfuzz.Run(t, func(*testing.T) { err = smRunSchedule(steps, plant) })
		if err != nil {
			caught++
			if first == nil {
				first = err
			}
		}
	}
	return caught, first
}

func TestSecretMetadataCacheSynctestModel(t *testing.T) {
	seeds := smSeeds()
	if n, err := smRunAll(t, seeds, nil); n != 0 {
		t.Fatalf("%d of %d hand-written schedules fail; first: %v", n, len(seeds), err)
	}
	random := smRandomSchedules(300)
	if n, err := smRunAll(t, random, nil); n != 0 {
		t.Fatalf("%d of %d random schedules fail; first: %v", n, len(random), err)
	}
}

// Each plant changes one bound of the cache the test builds; the check must
// fail on the hand-written seeds alone.
func TestSecretMetadataCacheSynctestPlantedBoundIsCaught(t *testing.T) {
	plants := []struct {
		name  string
		plant func(*secretMetadataCache)
	}{
		{"served 1ns past the TTL", func(c *secretMetadataCache) { c.ttl = smTTL + time.Nanosecond }},
		{"dropped 1ns before the TTL", func(c *secretMetadataCache) { c.ttl = smTTL - time.Nanosecond }},
		{"no sweep timer", func(c *secretMetadataCache) { c.afterFunc = nil }},
		{"sweep every 10 minutes", func(c *secretMetadataCache) { c.sweepEvery = 10 * time.Minute }},
		{"cap one too large", func(c *secretMetadataCache) { c.maxEntries = smMaxKeys + 1 }},
	}
	seeds := smSeeds()
	for _, p := range plants {
		t.Run(p.name, func(t *testing.T) {
			n, err := smRunAll(t, seeds, p.plant)
			if n == 0 {
				t.Fatalf("no hand-written schedule caught %q: the bound check is vacuous", p.name)
			}
			t.Logf("%d of %d schedules caught it; first: %v", n, len(seeds), err)
		})
	}
}
