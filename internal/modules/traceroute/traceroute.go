// Package traceroute records the network path to the target, hop by hop.
//
// The path changes between runs (routers, load balancers, timings), so it is
// never a comparable fact: it is one INFO finding with the hops under raw.
package traceroute

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/samma-io/samma-basic-scanner/internal/finding"
	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

var pathCheck = finding.Check{
	ID: "SAMMA-BASIC-TRACEROUTE-PATH", Severity: finding.Info,
	Title:       "Network path observed",
	Remediation: "No action is needed. This record keeps the hop-by-hop path so routing changes can be seen.",
}

// reply is what one probe got back.
type reply struct {
	From netip.Addr // invalid when nothing answered
	RTT  time.Duration
	// Done is true when the probe ended the trace: the target answered, or a
	// router said the target cannot be reached.
	Done, Reached bool
}

// probeFunc sends one probe that expires after ttl hops.
type probeFunc func(ctx context.Context, dst netip.Addr, ttl int, timeout time.Duration) (reply, error)

// Module traces the path to the first address of the target.
type Module struct {
	MaxHops int
	Timeout time.Duration
	probe   probeFunc // tests only; the platform probe when nil
}

func (Module) Name() string { return "traceroute" }

type hop struct {
	Hop   int      `json:"hop"`
	IP    *string  `json:"ip"`
	RTTms *float64 `json:"rtt_ms"`
}

func (m Module) Scan(ctx context.Context, t scan.Target) (scan.Result, error) {
	maxHops, timeout, probe := m.MaxHops, m.Timeout, m.probe
	if maxHops == 0 {
		maxHops = 30
	}
	if timeout == 0 {
		timeout = 2 * time.Second
	}
	if probe == nil {
		probe = sendProbe
	}
	if len(t.Addrs) == 0 {
		return scan.Result{}, errors.New("no address to trace")
	}
	dst := t.Addrs[0]

	// Every TTL at once: the trace takes one timeout, not one per silent hop.
	replies := make([]reply, maxHops)
	errs := make([]error, maxHops)
	var wg sync.WaitGroup
	for i := range replies {
		wg.Add(1)
		go func() {
			defer wg.Done()
			replies[i], errs[i] = probe(ctx, dst, i+1, timeout)
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return scan.Result{}, err
	}

	// The path ends at the first probe that ended the trace, else at the last
	// hop that answered; silent hops after that say nothing.
	last, reached := -1, false
	for i, r := range replies {
		if r.Done {
			last, reached = i, r.Reached
			break
		}
		if r.From.IsValid() {
			last = i
		}
	}
	if last < 0 {
		return scan.Result{}, firstErr(errs, "no hop answered")
	}
	hops := make([]hop, 0, last+1)
	for i := 0; i <= last; i++ {
		h := hop{Hop: i + 1}
		if r := replies[i]; r.From.IsValid() {
			ip := r.From.String()
			ms := float64(r.RTT.Round(100*time.Microsecond)) / float64(time.Millisecond)
			h.IP, h.RTTms = &ip, &ms
		}
		hops = append(hops, h)
	}
	return scan.Result{Problems: []scan.Problem{{
		Check:    pathCheck,
		Endpoint: finding.Endpoint{Scheme: "traceroute"},
		Evidence: summarize(hops),
		Raw:      map[string]any{"hops": hops, "reached": reached},
	}}}, nil
}

func firstErr(errs []error, fallback string) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return errors.New(fallback)
}

func summarize(hops []hop) string {
	parts := make([]string, len(hops))
	for i, h := range hops {
		if h.IP == nil {
			parts[i] = fmt.Sprintf("%d *", h.Hop)
		} else {
			parts[i] = fmt.Sprintf("%d %s %.1fms", h.Hop, *h.IP, *h.RTTms)
		}
	}
	return fmt.Sprintf("%d hop(s): %s", len(hops), strings.Join(parts, "; "))
}
