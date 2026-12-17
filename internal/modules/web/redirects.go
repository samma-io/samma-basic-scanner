package web

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/samma-io/samma-basic-scanner/internal/finding"
	"github.com/samma-io/samma-basic-scanner/internal/normalize"
	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

var noHTTPS = finding.Check{
	ID: "SAMMA-BASIC-REDIRECTS-NO-HTTPS", Severity: finding.Medium,
	Title:       "HTTP is served without a redirect to HTTPS",
	Remediation: "Redirect every HTTP request to HTTPS.",
}

// Redirects records where HTTP and HTTPS requests for "/" end up.
type Redirects struct{ Site *Site }

func (Redirects) Name() string { return "redirects" }

func (m Redirects) Scan(ctx context.Context, t scan.Target) (scan.Result, error) {
	m.Site.load(ctx, t)
	res := scan.Result{Facts: scan.Facts{}, Info: map[string]any{}}
	var errs []error
	add := func(key string, c Chain) {
		if c.Err != nil && !c.Refused {
			errs = append(errs, fmt.Errorf("%s: %w", key, c.Err))
			return
		}
		// A chain is ordered, so it is one value rather than a set of hops.
		values := []string{}
		if len(c.Hops) > 0 {
			steps := []string{}
			for _, h := range c.Hops {
				step := fmt.Sprintf("%d %s", h.Status, normalize.URL(h.URL))
				if h.Next != nil {
					step += " => " + normalize.URL(h.Next)
				}
				steps = append(steps, step)
			}
			values = []string{strings.Join(steps, " | ")}
		}
		res.Facts[key] = values
	}
	add("http", m.Site.plain)
	add("https", m.Site.safe)
	if len(res.Facts) == 0 {
		return res, errors.Join(errs...)
	}

	if final := m.Site.plain.Final(); m.Site.plain.Err == nil && final != nil && final.URL.Scheme == "http" {
		if final.Next == nil && final.Status < 400 || final.Next != nil && final.Next.Scheme != "https" {
			res.Problems = []scan.Problem{{Check: noHTTPS, Endpoint: finding.Endpoint{Port: 80, Scheme: "http"},
				Evidence: fmt.Sprintf("%s answers %d", normalize.URL(final.URL), final.Status)}}
		}
	}
	return res, nil
}
