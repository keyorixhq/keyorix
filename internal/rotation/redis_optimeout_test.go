package rotation

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// Guard-removed control for redisOpTimeout (GUARD-CONTROLS-TAILS-1, follow-up to
// #6479). SetUserPassword must put a deadline of redisOpTimeout on the command
// context. A hook reads the deadline go-redis was handed and swallows the command, so
// nothing touches the network and nothing waits for the 10 s to pass.

type deadlineProbe struct {
	deadline time.Time
	ok       bool
	calls    int
}

func (p *deadlineProbe) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return next(ctx, network, addr)
	}
}

func (p *deadlineProbe) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, _ redis.Cmder) error {
		p.calls++
		p.deadline, p.ok = ctx.Deadline()
		return nil
	}
}

func (p *deadlineProbe) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func probedClient() (*redis.Client, *deadlineProbe) {
	p := &deadlineProbe{}
	c := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	c.AddHook(p)
	return c, p
}

func TestRedisSetUserPassword_BoundedByOpTimeout(t *testing.T) {
	c, p := probedClient()
	t.Cleanup(func() { _ = c.Close() })

	if err := (&redisClientConn{client: c}).SetUserPassword(context.Background(), "svc", "pw"); err != nil {
		t.Fatalf("SetUserPassword: %v", err)
	}
	if p.calls != 1 {
		t.Fatalf("command reached the client %d times, want 1", p.calls)
	}
	if !p.ok {
		t.Fatal("the command context has no deadline: a silent Redis would hang the rotation")
	}
	left := time.Until(p.deadline)
	if left <= redisOpTimeout-2*time.Second || left > redisOpTimeout {
		t.Fatalf("command deadline is %v away, want about redisOpTimeout (%v)", left, redisOpTimeout)
	}
}

// A caller deadline shorter than the op timeout still wins.
func TestRedisSetUserPassword_CallerDeadlineStillWins(t *testing.T) {
	c, p := probedClient()
	t.Cleanup(func() { _ = c.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := (&redisClientConn{client: c}).SetUserPassword(ctx, "svc", "pw"); err != nil {
		t.Fatalf("SetUserPassword: %v", err)
	}
	if left := time.Until(p.deadline); !p.ok || left > time.Second {
		t.Fatalf("deadline %v (ok=%v) is later than the caller's 1s", left, p.ok)
	}
}

// Control: the same command without the WithTimeout wrapper (what SetUserPassword
// would do with the guard removed) carries no deadline, so the assertions above are
// red when the wrapper goes.
func TestRedisSetUserPassword_GuardRemoved_ControlHasNoDeadline(t *testing.T) {
	c, p := probedClient()
	t.Cleanup(func() { _ = c.Close() })

	if err := c.Do(context.Background(), "ACL", "SETUSER", "svc", "resetpass", ">pw").Err(); err != nil {
		t.Fatalf("Do: %v", err)
	}
	if p.ok {
		t.Fatal("control observed a deadline without the guard: the probe cannot tell the guard from its absence")
	}
}
