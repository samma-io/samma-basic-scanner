// Package normalize turns observed values into a stable form, so that two
// runs against an unchanged target give byte-identical facts.
package normalize

import (
	"net/netip"
	"slices"
	"strings"
)

// MaxList is the longest fact list kept; longer ones are cut after sorting.
const MaxList = 200

// Set returns the values trimmed, sorted and without duplicates or blanks.
// It never returns nil: an empty list means "nothing there", which is a fact.
func Set(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Hostname lowercases a DNS name and drops the trailing dot.
func Hostname(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// Prefix maps an address to its /24 (IPv4) or /48 (IPv6). Load balancers
// rotate addresses inside a network; the network itself rarely changes.
func Prefix(addr netip.Addr) string {
	addr = addr.Unmap()
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}
