package redishostile

import (
	"bufio"
	"net"
	"testing"
)

// snapConn records, at the moment the server hands a reply to the connection, what the
// server's observation counters say about the step being answered.
type snapConn struct {
	net.Conn
	obs     *serverObs
	stats   *stepStats
	step    handshakeStep
	sent    []int64
	errSent []int64
	stepN   []int64
}

func (c *snapConn) Write(p []byte) (int, error) {
	c.sent = append(c.sent, c.obs.sent[c.step].Load())
	c.errSent = append(c.errSent, c.obs.errSent[c.step].Load())
	c.stepN = append(c.stepN, c.stats.n[c.step].Load())
	return c.Conn.Write(p)
}

// TestServeHandshakeRecordsBeforeReply: the oracles in driveHandshake read serverObs as
// soon as the client call returns, and the client can return as soon as it has the
// reply. So every counter for a step must already include the reply when its bytes are
// written; otherwise a reply that was sent can be read as "never sent" (pooled-conn
// fires on a legitimately pooled connection, auth-error misses a rejected AUTH). This
// checks the ordering directly, with no timing involved.
func TestServeHandshakeRecordsBeforeReply(t *testing.T) {
	cases := []struct {
		name string
		step handshakeStep
		cmd  string
		plan []byte
	}{
		{"ping-error", stPing, "*1\r\n$4\r\nPING\r\n", encodePlan(0, stepSpec{stPing, 2, "NOAUTH Authentication required"})},
		{"ping-error-after-attribute", stPing, "*1\r\n$4\r\nPING\r\n", encodePlan(0, stepSpec{stPing, 10, string([]byte{1}) + "x"})},
		{"auth-error", stAuth, "*2\r\n$4\r\nAUTH\r\n$2\r\npw\r\n", encodePlan(0, stepSpec{stAuth, 2, "WRONGPASS no"})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := decodeHandshake(tc.plan)
			if !plan.replies[tc.step].errFrame {
				t.Fatalf("harness: plan for %s must be an error frame", tc.step)
			}
			srvSide, cliSide := net.Pipe()
			obs, stats := &serverObs{}, &stepStats{}
			sc := &snapConn{Conn: srvSide, obs: obs, stats: stats, step: tc.step}
			done := make(chan struct{})
			go func() {
				defer close(done)
				serveHandshake(sc, plan, obs, stats)
			}()
			if _, err := cliSide.Write([]byte(tc.cmd)); err != nil {
				t.Fatalf("write command: %v", err)
			}
			want := plan.replies[tc.step].b
			got := make([]byte, len(want))
			if _, err := readFull(bufio.NewReader(cliSide), got); err != nil {
				t.Fatalf("read reply: %v", err)
			}
			_ = cliSide.Close()
			<-done
			if len(sc.sent) != 1 {
				t.Fatalf("expected one reply write, got %d", len(sc.sent))
			}
			if sc.sent[0] != 1 || sc.errSent[0] != 1 || sc.stepN[0] != 1 {
				t.Fatalf("%s reply was written before it was recorded: at write time sent=%d errSent=%d stats=%d, want 1/1/1",
					tc.step, sc.sent[0], sc.errSent[0], sc.stepN[0])
			}
		})
	}
}
