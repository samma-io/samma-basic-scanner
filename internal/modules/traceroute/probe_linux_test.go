//go:build linux

package traceroute

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// On loopback the first probe reaches the host and gets port unreachable.
func TestLoopbackIsReachedAtHopOne(t *testing.T) {
	lo := netip.MustParseAddr("127.0.0.1")
	r, err := sendProbe(context.Background(), lo, 1, time.Second)
	if err != nil {
		t.Skipf("no UDP error queue here: %v", err)
	}
	if !r.Done || !r.Reached || r.From != lo {
		t.Fatalf("got %+v", r)
	}
}
