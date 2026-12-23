package egressref

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

// TestRebindDNS_InstallDoesNotRaceWithALookup: Install and restore used to assign
// net.DefaultResolver, which every lookup reads unsynchronised, so a dial still running
// in the process (a leaked background job) was a DATA RACE under -race (#5938). The
// lookups here run while Install/restore loop; the test is only meaningful under -race.
func TestRebindDNS_InstallDoesNotRaceWithALookup(t *testing.T) {
	dns := NewRebindDNS([]Addr{Decode(0, 127, 0, 0, 1)}, nil)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				// A literal never reaches the stub, so this loop reads the variable as
				// often as it can; the named lookup goes through the installed server.
				_, _ = net.DefaultResolver.LookupIPAddr(context.Background(), "127.0.0.1")
				ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
				_, _ = net.DefaultResolver.LookupIPAddr(ctx, rebindName)
				cancel()
			}
		}()
	}
	for range 2000 {
		dns.Install()()
	}
	close(stop)
	wg.Wait()

	// The readers above used up this server's first answer; a fresh one proves the
	// installed server is the one the process-wide resolver asks.
	restore := NewRebindDNS([]Addr{Decode(0, 127, 0, 0, 1)}, nil).Install()
	defer restore()
	addrs, err := net.DefaultResolver.LookupIPAddr(context.Background(), rebindName)
	if err != nil || len(addrs) == 0 {
		t.Fatalf("an installed server must answer the lookup: %v, %v", addrs, err)
	}
}
