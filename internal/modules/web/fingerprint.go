package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"

	"github.com/samma-io/samma-basic-scanner/internal/fingerprint"
	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

// notFoundPath is fixed, so two runs ask for the same thing.
const notFoundPath = "/samma-not-found-probe"

// Fingerprint names what runs behind the front page, by matching the embedded
// rules against what the other web modules saw. It adds one request, for a
// path that does not exist, because error pages often name the server.
type Fingerprint struct {
	Site   *Site
	Engine *fingerprint.Engine // the embedded rules when nil
}

func (Fingerprint) Name() string { return "fingerprint" }

func (m Fingerprint) Scan(ctx context.Context, t scan.Target) (scan.Result, error) {
	engine := m.Engine
	if engine == nil {
		var err error
		if engine, err = fingerprint.Load(); err != nil {
			return scan.Result{}, err
		}
	}
	c, ep, err := m.Site.page(ctx, t)
	res := scan.Result{Endpoint: ep, Facts: scan.Facts{}, Info: map[string]any{}}
	if errors.Is(err, errGone) {
		res.Facts["technologies"] = []string{}
		return res, nil
	}
	if err != nil {
		return res, err
	}
	final := c.Final()
	subject := fingerprint.Subject{Header: final.Header}
	for _, hop := range c.Hops {
		for _, ck := range (&http.Response{Header: hop.Header}).Cookies() {
			subject.Cookies = append(subject.Cookies, ck.Name)
		}
	}
	// A redirect to another host: the page is not this target's to describe,
	// but the server that answered still is.
	if final.Next == nil {
		p := parse(c.Body)
		subject.Body, subject.Title, subject.Generator = string(c.Body), p.title, p.generator
		for _, s := range p.scripts {
			subject.Scripts = append(subject.Scripts, s.url)
		}
		if icon, err := (Content{Site: m.Site}).favicon(ctx, final.URL, p.icons); err == nil && len(icon) > 0 {
			subject.Favicon = icon[0]
		}
		if u, err := final.URL.Parse(notFoundPath); err == nil {
			if resp, body, err := m.Site.get(ctx, u); err == nil {
				subject.NotFound = &fingerprint.Page{Status: resp.StatusCode, Header: resp.Header, Body: string(body)}
			} else {
				res.Info["notfound_error"] = err.Error()
			}
		}
	}

	techs, detail := []string{}, []map[string]any{}
	for _, match := range engine.Detect(subject) {
		techs = append(techs, match.Tech())
		detail = append(detail, map[string]any{
			"name": match.Name, "category": match.Category, "version": match.Version,
			"confidence": strconv.Itoa(match.Confidence), "evidence": match.Evidence,
		})
	}
	slices.Sort(techs)
	res.Facts["technologies"] = techs
	res.Info["matches"] = detail
	return res, nil
}
