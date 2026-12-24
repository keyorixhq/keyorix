package egressref

import (
	"context"
	"net"
	"sync"
	"testing"
)

// TestRebindDNS_InstallDoesNotRaceWithALookup: Install and restore used to assign
// net.DefaultResolver, which every lookup reads unsynchronised, so a dial still running
// in the process (a leaked background job) was a DATA RACE under -race (#5938). The
// lookups here run while Install/restore loop; the race half is only meaningful under
// -race.
//
// The test is hermetic (#5992). A base server is installed for the whole test, so
// restore puts it back instead of leaving no server: no lookup ever leaves for the real
// resolver, and every lookup is answered at once, so the readers need no deadline. Before,
// restore left no server between iterations, a reader's lookup then went to the system
// resolver, outlived its 50 ms deadline under CI load, and, because the net package
// shares one in-flight lookup per name between callers (and keeps it running when a
// caller that shared it gives up), the final check below joined that leftover lookup and
// got its "no such host". The final check also asks a name no reader asks, from a server
// that gives the same answer to every query, so neither a shared lookup nor a late dial
// can change what it sees.
func TestRebindDNS_InstallDoesNotRaceWithALookup(t *testing.T) {
	loop := []Addr{Decode(0, 127, 0, 0, 1)}
	defer NewRebindDNS(loop, loop).Install()()

	const readerName = "race." + rebindName
	dns := NewRebindDNS(loop, nil)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				// A literal never reaches a server, so this lookup reads the variable as
				// often as it can; the named lookup goes through the installed server.
				_, _ = net.DefaultResolver.LookupIPAddr(context.Background(), "127.0.0.1")
				_, _ = net.DefaultResolver.LookupIPAddr(context.Background(), readerName)
			}
		})
	}
	for range 2000 {
		dns.Install()()
	}
	close(stop)
	wg.Wait()

	// A fresh server proves the installed server is the one the process-wide resolver
	// asks: the base server never answers this name with nothing, but neither would a
	// fresh one, so it answers 127.0.0.2 to tell the two apart.
	want := Decode(0, 127, 0, 0, 2)
	restore := NewRebindDNS([]Addr{want}, []Addr{want}).Install()
	defer restore()
	addrs, err := net.DefaultResolver.LookupIPAddr(context.Background(), "check."+rebindName)
	if err != nil || len(addrs) != 1 || !addrs[0].IP.Equal(want.IP) {
		t.Fatalf("an installed server must answer the lookup with %s: %v, %v", want, addrs, err)
	}
}
