package localca

import (
	"net"
	"testing"
)

func TestConstraintSets_IPv4IsA4ByteSlash32(t *testing.T) {
	n, err := ParseNames([]string{"10.20.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	dns, ranges := n.constraintSets()
	if len(dns) != 1 || dns[0] != "localhost" {
		t.Fatalf("dns = %v, want just localhost for an IP-only list", dns)
	}
	if len(ranges) != 3 {
		t.Fatalf("ranges = %v, want the address plus the two loopbacks", ranges)
	}
	if len(ranges[0].IP) != net.IPv4len || len(ranges[0].Mask) != net.IPv4len {
		t.Fatalf("IPv4 constraint must be a 4-byte /32, got %v", ranges[0])
	}
	if ones, bits := ranges[2].Mask.Size(); ones != 128 || bits != 128 {
		t.Fatalf("IPv6 constraint must be a /128, got %v", ranges[2])
	}
}
