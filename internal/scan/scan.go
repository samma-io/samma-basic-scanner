// Package scan defines what a module is and runs the modules of one scan.
package scan

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/samma-io/samma-basic-scanner/internal/finding"
	"github.com/samma-io/samma-basic-scanner/internal/normalize"
)

// Target is the host being scanned.
type Target struct {
	Host string
	// Addrs are the resolved addresses, IPv4 first, each family sorted.
	Addrs []netip.Addr
}

// Address is the one address port-level modules connect to.
func (t Target) Address() string {
	if len(t.Addrs) == 0 {
		return t.Host
	}
	return t.Addrs[0].String()
}

// Facts maps a key to its values. A key that is present and empty means the
// thing is gone; a key that is missing means this run could not tell.
type Facts map[string][]string

// Problem is something wrong with the target, as opposed to a plain fact.
type Problem struct {
	Check    finding.Check
	Endpoint finding.Endpoint
	Evidence string
	// Raw is optional detail stored with the finding.
	Raw map[string]any
}

// Result is what a module found.
type Result struct {
	Endpoint finding.Endpoint
	Facts    Facts
	// Info is stored with the facts and never compared between runs.
	Info     map[string]any
	Problems []Problem
}

// Module looks at one side of a target.
type Module interface {
	Name() string
	Scan(ctx context.Context, t Target) (Result, error)
}

// Emit publishes one finding; the run implements it.
type Emit func(check finding.Check, ep finding.Endpoint, evidence string, raw map[string]any) error

// Modules runs every module and emits its fact finding and problems. A failing
// module emits nothing, so it is never read as "everything disappeared". It
// returns an error when a module failed, after all of them had their turn.
func Modules(ctx context.Context, t Target, modules []Module, emit Emit) (failed []string, total int, err error) {
	for _, m := range modules {
		res, scanErr := run(ctx, m, t)
		if ctx.Err() != nil {
			return failed, len(modules), ctx.Err()
		}
		if scanErr != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", m.Name(), scanErr))
			continue
		}
		if len(res.Facts) > 0 {
			facts, truncated := Canonical(res.Facts)
			raw := map[string]any{"facts": facts, "info": res.Info}
			if len(truncated) > 0 {
				raw["truncated"] = truncated
			}
			check := finding.Check{
				ID:       "SAMMA-BASIC-FACT-" + strings.ToUpper(m.Name()),
				Severity: finding.Info,
				Title:    "Observed " + m.Name() + " facts",
			}
			if err := emit(check, res.Endpoint, summary(facts), raw); err != nil {
				return failed, len(modules), err
			}
		}
		for _, p := range res.Problems {
			if err := emit(p.Check, p.Endpoint, p.Evidence, p.Raw); err != nil {
				return failed, len(modules), err
			}
		}
	}
	return failed, len(modules), nil
}

func run(ctx context.Context, m Module, t Target) (res Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return m.Scan(ctx, t)
}

// Canonical sorts and caps every list and names the ones that were cut.
func Canonical(in Facts) (Facts, []string) {
	out := Facts{}
	var truncated []string
	for k, v := range in {
		set := normalize.Set(v)
		if len(set) > normalize.MaxList {
			set = set[:normalize.MaxList]
			truncated = append(truncated, k)
		}
		out[k] = set
	}
	slices.Sort(truncated)
	return out, truncated
}

func summary(f Facts) string {
	keys := make([]string, 0, len(f))
	for k := range f {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%d", k, len(f[k]))
	}
	return strings.Join(parts, " ")
}
