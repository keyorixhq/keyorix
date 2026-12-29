package http

import (
	"context"
	"os"
	"slices"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core"
)

// rebuiltWorld hands a fuzz target its world and replaces the world every
// `every` inputs, so whatever one world accumulates (append-only rows, caches)
// stays bounded instead of growing for the whole run. A world's cleanups
// (servers, connections, cores, databases, temp dirs) belong to that world and
// run when it is replaced or when the fuzz test ends, not when the input that
// happened to build it ends. FUZZ-DECAY-1.
type rebuiltWorld[W any] struct {
	every int
	build func(tb testing.TB) W
	cur   W
	scope *worldScope
	used  int
}

// get returns the current world, building a new one first when there is none
// or the current one has served `every` inputs. A build that fails runs the
// cleanups it registered before the failure.
func (r *rebuiltWorld[W]) get(tb testing.TB) W {
	if r.scope == nil || r.used >= r.every {
		r.close(tb)
		s := &worldScope{TB: tb}
		built := false
		defer func() {
			if !built {
				s.run(tb)
			}
		}()
		r.cur = r.build(s)
		built = true
		r.scope, r.used = s, 0
	}
	r.used++
	return r.cur
}

// close runs the current world's cleanups, reporting through tb (which must
// still be live: the test asking for a new world, or the fuzz test itself).
func (r *rebuiltWorld[W]) close(tb testing.TB) {
	if r.scope != nil {
		r.scope.run(tb)
	}
	var zero W
	r.cur, r.scope, r.used = zero, nil, 0
}

// worldScope is the testing.TB a world is built with. Failures go to the test
// that asked for the world; Cleanup and TempDir are held until the world is
// replaced, because the asking test ends long before the world does.
type worldScope struct {
	testing.TB
	cleanups []func()
}

func (s *worldScope) Cleanup(fn func()) { s.cleanups = append(s.cleanups, fn) }

func (s *worldScope) TempDir() string {
	dir, err := os.MkdirTemp("", "fuzzworld-")
	if err != nil {
		s.Fatalf("fuzz world temp dir: %v", err)
	}
	s.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// run runs the cleanups last-registered first, like testing does, with tb as
// the live test for anything a cleanup reports.
func (s *worldScope) run(tb testing.TB) {
	s.TB = tb
	for _, fn := range slices.Backward(s.cleanups) {
		fn()
	}
	s.cleanups = nil
}

// quiesceFuzzCore retires a world's core: pending read-denial audit rows are
// flushed, every in-flight background goroutine (handlers, gRPC services,
// core) is waited for, and the last-used coalescer is stopped. A world's
// databases are closed only after this, so no retired goroutine is still
// writing (or holding the database-wide audit lock) when the next world starts.
func quiesceFuzzCore(c *core.KeyorixCore) {
	c.FlushSecretReadDenials()
	drainAllBackgroundGoroutines()
	c.StopLastUsed(context.Background())
}
