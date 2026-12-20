package web

import (
	"context"
	"errors"
	"strings"

	"github.com/samma-io/samma-basic-scanner/internal/finding"
	"github.com/samma-io/samma-basic-scanner/internal/normalize"
	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

// compared are the headers that say something about security or software.
var compared = []string{
	"strict-transport-security", "content-security-policy", "content-security-policy-report-only",
	"x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy",
	"cross-origin-opener-policy", "cross-origin-embedder-policy", "cross-origin-resource-policy",
	"access-control-allow-origin", "access-control-allow-credentials", "server", "x-powered-by",
}

func header(id, severity, title, fix string) finding.Check {
	return finding.Check{ID: "SAMMA-BASIC-HEADERS-" + id, Severity: severity, Title: title, Remediation: fix}
}

var (
	noHSTS        = header("NO-HSTS", finding.Medium, "Strict-Transport-Security is missing", "Send Strict-Transport-Security on HTTPS responses.")
	noCSP         = header("NO-CSP", finding.Low, "Content-Security-Policy is missing", "Send a Content-Security-Policy.")
	noSniff       = header("NO-NOSNIFF", finding.Low, "X-Content-Type-Options is missing", "Send X-Content-Type-Options: nosniff.")
	noFraming     = header("NO-FRAME-PROTECTION", finding.Low, "Page may be framed by other sites", "Set frame-ancestors in the CSP, or X-Frame-Options.")
	noReferrer    = header("NO-REFERRER-POLICY", finding.Low, "Referrer-Policy is missing", "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter) so URLs are not leaked to other sites.")
	noPermissions = header("NO-PERMISSIONS-POLICY", finding.Info, "Permissions-Policy is missing", "Send a Permissions-Policy that disables browser features the site does not use, such as camera, microphone and geolocation.")
	version       = header("VERSION-BANNER", finding.Low, "Response header reveals a software version", "Remove version numbers from Server and X-Powered-By.")
)

// Headers records the security headers of the front page.
type Headers struct{ Site *Site }

func (Headers) Name() string { return "headers" }

func (m Headers) Scan(ctx context.Context, t scan.Target) (scan.Result, error) {
	c, ep, err := m.Site.page(ctx, t)
	res := scan.Result{Endpoint: ep, Facts: scan.Facts{}, Info: map[string]any{}}
	gone := errors.Is(err, errGone)
	if err != nil && !gone {
		return res, err
	}
	for _, name := range compared {
		res.Facts[name] = []string{}
	}
	if gone {
		return res, nil
	}
	final := c.Final()
	for _, name := range compared {
		for _, v := range final.Header.Values(name) {
			res.Facts[name] = append(res.Facts[name], normalize.Header(v))
		}
	}
	all := map[string]string{}
	for name, values := range final.Header {
		if !strings.EqualFold(name, "set-cookie") { // never cookie values
			all[strings.ToLower(name)] = strings.Join(values, ", ")
		}
	}
	res.Info["headers"], res.Info["status"] = all, final.Status

	// Redirect answers and error pages of other hosts are not the site's pages.
	if final.Next != nil {
		return res, nil
	}
	problem := func(c finding.Check, evidence string) {
		res.Problems = append(res.Problems, scan.Problem{Check: c, Endpoint: ep, Evidence: evidence})
	}
	h := final.Header
	csp := strings.ToLower(strings.Join(h.Values("content-security-policy"), "; "))
	if ep.Scheme == "https" && h.Get("strict-transport-security") == "" {
		problem(noHSTS, "")
	}
	if csp == "" {
		problem(noCSP, "")
	}
	if !strings.EqualFold(h.Get("x-content-type-options"), "nosniff") {
		problem(noSniff, "")
	}
	if h.Get("x-frame-options") == "" && !strings.Contains(csp, "frame-ancestors") {
		problem(noFraming, "")
	}
	if h.Get("referrer-policy") == "" {
		problem(noReferrer, "")
	}
	if h.Get("permissions-policy") == "" {
		problem(noPermissions, "")
	}
	var banners []string
	for _, name := range []string{"server", "x-powered-by"} {
		if v := h.Get(name); strings.ContainsAny(v, "0123456789") && strings.Contains(v, "/") || name == "x-powered-by" && strings.ContainsAny(v, "0123456789") {
			banners = append(banners, name+": "+v)
		}
	}
	if len(banners) > 0 {
		problem(version, strings.Join(banners, ", "))
	}
	return res, nil
}
