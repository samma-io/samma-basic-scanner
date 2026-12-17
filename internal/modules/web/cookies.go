package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/samma-io/samma-basic-scanner/internal/finding"
	"github.com/samma-io/samma-basic-scanner/internal/normalize"
	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

var insecureCookie = finding.Check{
	ID: "SAMMA-BASIC-COOKIES-FLAGS", Severity: finding.Medium,
	Title:       "Cookie is set without Secure, HttpOnly or SameSite",
	Remediation: "Set Secure, HttpOnly and SameSite on cookies that scripts do not need to read.",
}

// Cookies records cookie names and flags. Values are never read into anything.
type Cookies struct{ Site *Site }

func (Cookies) Name() string { return "cookies" }

func (m Cookies) Scan(ctx context.Context, t scan.Target) (scan.Result, error) {
	c, ep, err := m.Site.page(ctx, t)
	res := scan.Result{Endpoint: ep, Facts: scan.Facts{}, Info: map[string]any{}}
	if errors.Is(err, errGone) {
		res.Facts["cookies"] = []string{}
		return res, nil
	}
	if err != nil {
		return res, err
	}
	values, weak := []string{}, []string{}
	for _, hop := range c.Hops {
		for _, ck := range (&http.Response{Header: hop.Header}).Cookies() {
			name := normalize.Token(ck.Name)
			flags, missing := []string{name}, []string{}
			flag := func(set bool, n string) {
				if set {
					flags = append(flags, n)
				} else {
					missing = append(missing, n)
				}
			}
			flag(ck.Secure, "Secure")
			flag(ck.HttpOnly, "HttpOnly")
			same := map[http.SameSite]string{http.SameSiteLaxMode: "Lax", http.SameSiteStrictMode: "Strict", http.SameSiteNoneMode: "None"}[ck.SameSite]
			if same != "" {
				flags = append(flags, "SameSite="+same)
			} else {
				missing = append(missing, "SameSite")
			}
			values = append(values, strings.Join(flags, "; "))
			if len(missing) > 0 {
				weak = append(weak, name+" lacks "+strings.Join(missing, ", "))
			}
		}
	}
	res.Facts["cookies"] = values
	if len(weak) > 0 {
		slices.Sort(weak)
		res.Problems = []scan.Problem{{Check: insecureCookie, Endpoint: ep, Evidence: strings.Join(slices.Compact(weak), "; ")}}
	}
	return res, nil
}
