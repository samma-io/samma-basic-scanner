package traceroute

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

func target(a string) scan.Target {
	return scan.Target{Host: "x", Addrs: []netip.Addr{netip.MustParseAddr(a)}}
}

func TestPathEndsAtTheTarget(t *testing.T) {
	answers := map[int]reply{
		1: {From: netip.MustParseAddr("10.0.0.1"), RTT: time.Millisecond},
		3: {From: netip.MustParseAddr("203.0.113.9"), RTT: 3 * time.Millisecond, Done: true, Reached: true},
		5: {From: netip.MustParseAddr("203.0.113.9"), RTT: 3 * time.Millisecond, Done: true, Reached: true},
	}
	m := Module{MaxHops: 8, probe: func(_ context.Context, _ netip.Addr, ttl int, _ time.Duration) (reply, error) {
		return answers[ttl], nil
	}}
	res, err := m.Scan(context.Background(), target("203.0.113.9"))
	if err != nil {
		t.Fatal(err)
	}
	p := res.Problems[0]
	if want := "3 hop(s): 1 10.0.0.1 1.0ms; 2 *; 3 203.0.113.9 3.0ms"; p.Evidence != want {
		t.Fatalf("got %q, want %q", p.Evidence, want)
	}
	if p.Raw["reached"] != true || len(res.Facts) != 0 {
		t.Fatalf("raw %v facts %v", p.Raw, res.Facts)
	}
}

func TestTrailingSilenceIsDropped(t *testing.T) {
	m := Module{MaxHops: 5, probe: func(_ context.Context, _ netip.Addr, ttl int, _ time.Duration) (reply, error) {
		if ttl == 2 {
			return reply{From: netip.MustParseAddr("10.0.0.2")}, nil
		}
		return reply{}, nil
	}}
	res, err := m.Scan(context.Background(), target("203.0.113.9"))
	if err != nil {
		t.Fatal(err)
	}
	p := res.Problems[0]
	if !strings.HasPrefix(p.Evidence, "2 hop(s): 1 *; 2 10.0.0.2") || p.Raw["reached"] != false {
		t.Fatalf("%q %v", p.Evidence, p.Raw)
	}
}

func TestNoAnswerFails(t *testing.T) {
	m := Module{MaxHops: 3, probe: func(context.Context, netip.Addr, int, time.Duration) (reply, error) { return reply{}, nil }}
	if _, err := m.Scan(context.Background(), target("203.0.113.9")); err == nil {
		t.Fatal("want an error when no hop answers")
	}
}
