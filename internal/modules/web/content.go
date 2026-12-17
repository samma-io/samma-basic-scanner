package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/html"

	"github.com/samma-io/samma-basic-scanner/internal/finding"
	"github.com/samma-io/samma-basic-scanner/internal/normalize"
	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

var noSRI = finding.Check{
	ID: "SAMMA-BASIC-WEB-NO-SRI", Severity: finding.Low,
	Title:       "Third-party script is loaded without subresource integrity",
	Remediation: "Add an integrity attribute, or serve the script yourself.",
}

// Content records what the front page's HTML loads. Scripts that other scripts
// add at run time are not seen.
type Content struct{ Site *Site }

func (Content) Name() string { return "web" }

type page struct {
	scripts, styles, icons []ref
	inline                 int
	generator, title       string
}

type ref struct{ url, integrity string }

func parse(body []byte) page {
	var p page
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		kind := z.Next()
		if kind == html.ErrorToken {
			return p
		}
		if kind != html.StartTagToken && kind != html.SelfClosingTagToken {
			continue
		}
		tag := z.Token()
		attr := map[string]string{}
		for _, a := range tag.Attr {
			attr[a.Key] = a.Val
		}
		rel := strings.ToLower(attr["rel"])
		switch tag.Data {
		case "script":
			switch {
			case attr["src"] != "":
				p.scripts = append(p.scripts, ref{attr["src"], attr["integrity"]})
			case attr["type"] == "" || attr["type"] == "text/javascript" || attr["type"] == "module":
				p.inline++
			}
		case "link":
			r := ref{attr["href"], attr["integrity"]}
			switch {
			case r.url == "":
			case rel == "stylesheet":
				p.styles = append(p.styles, r)
			case rel == "modulepreload" || rel == "preload" && attr["as"] == "script":
				p.scripts = append(p.scripts, r)
			case strings.Contains(rel, "icon"):
				p.icons = append(p.icons, r)
			}
		case "meta":
			if strings.EqualFold(attr["name"], "generator") {
				p.generator = attr["content"]
			}
		case "title":
			if p.title == "" && z.Next() == html.TextToken {
				p.title = strings.TrimSpace(z.Token().Data)
			}
		}
	}
}

func (m Content) Scan(ctx context.Context, t scan.Target) (scan.Result, error) {
	c, ep, err := m.Site.page(ctx, t)
	res := scan.Result{Endpoint: ep, Facts: scan.Facts{}, Info: map[string]any{}}
	gone := errors.Is(err, errGone)
	if err != nil && !gone {
		return res, err
	}
	// A redirect to another host: the page is not this target's to describe.
	var p page
	var base *url.URL
	if !gone && c.Final().Next == nil {
		p, base = parse(c.Body), c.Final().URL
	}

	origins, scripts, styles, sri, unpinned := []string{}, []string{}, []string{}, []string{}, []string{}
	add := func(refs []ref, into *[]string, script bool) {
		for _, r := range refs {
			u, err := base.Parse(strings.TrimSpace(r.url))
			if err != nil || u.Scheme != "http" && u.Scheme != "https" {
				continue
			}
			value := normalize.URL(u)
			*into = append(*into, value)
			third := !strings.EqualFold(u.Hostname(), base.Hostname())
			if script && third {
				origins = append(origins, u.Scheme+"://"+strings.ToLower(u.Host))
				if r.integrity == "" {
					unpinned = append(unpinned, value)
				}
			}
			if r.integrity != "" {
				sri = append(sri, value+" "+r.integrity)
			}
		}
	}
	add(p.scripts, &scripts, true)
	add(p.styles, &styles, false)

	res.Facts["script_origins"] = origins
	res.Facts["scripts"] = scripts
	res.Facts["styles"] = styles
	res.Facts["sri"] = sri
	res.Facts["inline_scripts"] = []string{}
	res.Facts["generator"] = []string{}
	if base != nil {
		res.Facts["inline_scripts"] = []string{strconv.Itoa(p.inline)}
		res.Facts["generator"] = []string{p.generator}
		res.Info["title"] = p.title
	}
	if icon, err := m.favicon(ctx, base, p.icons); err != nil {
		res.Info["favicon_error"] = err.Error()
	} else {
		res.Facts["favicon_sha256"] = icon
	}
	if len(unpinned) > 0 {
		slices.Sort(unpinned)
		res.Problems = []scan.Problem{{Check: noSRI, Endpoint: ep, Evidence: strings.Join(slices.Compact(unpinned), " ")}}
	}
	return res, nil
}

// favicon hashes the icon when the target serves it itself.
func (m Content) favicon(ctx context.Context, base *url.URL, icons []ref) ([]string, error) {
	if base == nil {
		return []string{}, nil
	}
	href := "/favicon.ico"
	if len(icons) > 0 {
		hrefs := []string{}
		for _, i := range icons {
			hrefs = append(hrefs, i.url)
		}
		href = slices.Min(hrefs)
	}
	u, err := base.Parse(href)
	if err != nil || !strings.EqualFold(u.Hostname(), base.Hostname()) || u.Scheme != base.Scheme {
		return []string{}, nil
	}
	resp, body, err := m.Site.get(ctx, u)
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == 200:
		sum := sha256.Sum256(body)
		return []string{hex.EncodeToString(sum[:])}, nil
	case resp.StatusCode == 404 || resp.StatusCode == 410:
		return []string{}, nil
	}
	return nil, errors.New(resp.Status)
}
