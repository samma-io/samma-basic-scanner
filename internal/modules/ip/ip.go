// Package ip resolves the target and records where it lives.
package ip

import (
	"context"
	"net"
	"net/netip"
	"slices"

	"github.com/samma-io/samma-basic-scanner/internal/normalize"
	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

// lookups is how often the name is resolved; round-robin DNS answers with a
// part of its addresses, and the union is steadier than any one answer.
const lookups = 3

// Resolve returns every address of host, IPv4 first, each family sorted.
func Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}, nil
	}
	var all []netip.Addr
	var last error
	for range lookups {
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			last = err
			continue
		}
		for _, a := range addrs {
			all = append(all, a.Unmap())
		}
	}
	if len(all) == 0 {
		return nil, last
	}
	slices.SortFunc(all, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(all), nil
}

// Module reports the addresses the run already resolved.
type Module struct{}

func (Module) Name() string { return "ip" }

func (Module) Scan(_ context.Context, t scan.Target) (scan.Result, error) {
	v4, v6, all := []string{}, []string{}, []string{}
	for _, a := range t.Addrs {
		all = append(all, a.String())
		if a.Is4() {
			v4 = append(v4, normalize.Prefix(a))
		} else {
			v6 = append(v6, normalize.Prefix(a))
		}
	}
	return scan.Result{
		Facts: scan.Facts{"ipv4_prefixes": v4, "ipv6_prefixes": v6},
		Info:  map[string]any{"addresses": all, "connected": t.Address()},
	}, nil
}
