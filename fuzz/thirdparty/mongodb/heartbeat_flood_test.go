package mongofuzz

import (
	"context"
	"testing"

	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// Oracle (e) and the moreToCome exemption. See knownMoreToComeFlood for the driver behaviour.

// floodBodies are hello replies whose first byte has the OP_MSG moreToCome bit (0x02) and whose
// remainder is not a valid section: "20000" is KFZ-2026-130's body ('2' = 0x32); the second is
// the FuzzMongoReply input 587b3d7868ddfd95 found in the live corpus on 2026-11-25 ('b' = 0x62).
var floodBodies = [][]byte{
	[]byte("20000"),
	[]byte("b\x15\x00\x00\x00\x00\x00"),
}

// heartbeatsFor runs one hostile hello reply against the real driver and returns the failed
// server-monitor heartbeats seen once the first operation has returned. It deliberately does not
// go through runInteraction, whose oracle (e) exempts the known flood.
func heartbeatsFor(t *testing.T, mode, opSel, lenMode byte, body []byte) int64 {
	t.Helper()
	srv := newHostileServer(t, mode, opSel, lenMode, body)
	defer srv.close()
	dialer := &lingerDialer{}
	client, err := newHostileClient(srv.addr(), dialer)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), callWallBound)
	defer cancel()
	_, _ = drive(ctx, client, 0) // server selection fails; that is expected
	n := dialer.hbFailed.Load()
	_ = client.Disconnect(context.Background())
	return n
}

// TestMoreToComeHeartbeatFloodStillReproduces is the canary for the exemption: while the pinned
// driver floods, the exemption is justified; the day it stops flooding this test FAILS, which
// is the instruction to delete knownMoreToComeFlood and its two call sites. It is not a
// statement that the flood is acceptable.
func TestMoreToComeHeartbeatFloodStillReproduces(t *testing.T) {
	for _, body := range floodBodies {
		hb := heartbeatsFor(t, 0, 0, 0, body)
		if hb <= maxHeartbeatsPerInteraction {
			t.Fatalf("body %q: only %d failed heartbeats (bound %d): the driver no longer floods on a moreToCome hello with an unparseable body. Delete knownMoreToComeFlood and its exemptions in fuzz_mongo_test.go",
				body, hb, maxHeartbeatsPerInteraction)
		}
		t.Logf("body %q: %d failed heartbeats in one interaction (still flooding)", body, hb)
	}
}

// TestHeartbeatNoFloodWithoutMoreToCome is the green control: the same shapes with the flag bit
// cleared back off normally (2 heartbeats measured), so oracle (e) is quiet on them and the
// flood really is tied to the flag.
func TestHeartbeatNoFloodWithoutMoreToCome(t *testing.T) {
	for _, body := range [][]byte{[]byte("00000"), []byte("`\x15\x00\x00\x00\x00\x00")} {
		if hb := heartbeatsFor(t, 0, 0, 0, body); hb > maxHeartbeatsPerInteraction {
			t.Fatalf("body %q (moreToCome clear): %d failed heartbeats, bound %d: a flood without the flag is a NEW driver defect, not the known one",
				body, hb, maxHeartbeatsPerInteraction)
		}
		runInteraction(t, 0, 0, 0, 0, body) // oracle (e) inside must stay quiet too
	}
}

// TestHeartbeatFloodReport shows oracle (e) red and green on plain values: a flood the
// exemption does not cover fails, the same count under the exemption or below the bound does not.
func TestHeartbeatFloodReport(t *testing.T) {
	flood := int64(maxHeartbeatsPerInteraction + 1)
	auto, poll := options.ServerMonitoringModeAuto, options.ServerMonitoringModePoll
	cases := []struct {
		name                string
		monitoring          string
		hb                  int64
		mode, opSel, lenMod byte
		body                []byte
		wantFail            bool
	}{
		{"flood, no flag: red", auto, flood, 0, 0, 0, []byte("00000"), true},
		{"flood, flag, exempt shape: green", auto, flood, 0, 0, 0, []byte("20000"), false},
		{"flood, flag but odd mode (hello is canned): red", auto, flood, 1, 0, 0, []byte("20000"), true},
		{"flood, flag but OP_REPLY opcode: red", auto, flood, 0, 1, 0, []byte("20000"), true},
		{"flood, flag but dishonest length: red", auto, flood, 0, 0, 1, []byte("20000"), true},
		{"flood, empty body: red", auto, flood, 0, 0, 0, nil, true},
		{"at the bound, no flag: green", auto, maxHeartbeatsPerInteraction, 0, 0, 0, []byte("00000"), false},
		{"normal two heartbeats: green", auto, 2, 0, 0, 0, []byte("00000"), false},
		{"poll, flood, flag, shape that is exempt in auto: red", poll, flood, 0, 0, 0, []byte("20000"), true},
		{"poll, flood, no flag: red", poll, flood, 0, 0, 0, []byte("00000"), true},
		{"poll, normal two heartbeats, flag: green", poll, 2, 0, 0, 0, []byte("20000"), false},
	}
	for _, c := range cases {
		msg := heartbeatFloodReport(c.monitoring, c.hb, c.hb, c.mode, c.opSel, c.lenMod, c.body)
		if (msg != "") != c.wantFail {
			t.Errorf("%s: heartbeatFloodReport = %q, wantFail=%v", c.name, msg, c.wantFail)
		}
	}
}
