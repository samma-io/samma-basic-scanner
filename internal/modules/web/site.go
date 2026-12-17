// Package web looks at what a target serves over HTTP: redirects, security
// headers, cookies and the resources its front page loads. It requests only
// the target host, never a third party.
package web

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/samma-io/samma-basic-scanner/internal/finding"
	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

const (
	maxHops   = 10
	maxBody   = 2 << 20
	userAgent = "samma-basic-scanner (+https://samma.io)"
)

// Hop is one response of a redirect chain.
type Hop struct {
	URL    *url.URL
	Status int
	Header http.Header
	// Next is the redirect destination, when there is one.
	Next *url.URL
}

// Chain is the walk from one start URL.
type Chain struct {
	Hops []Hop
	// Body is the last response's, if that response is on the target.
	Body []byte
	// Refused: nothing listens there.
	Refused bool
	Err     error
}

// Final is the last response, or nil.
func (c Chain) Final() *Hop {
	if len(c.Hops) == 0 {
		return nil
	}
	return &c.Hops[len(c.Hops)-1]
}

// Site fetches the front page once and serves it to all web modules.
type Site struct {
	// HTTPPort and HTTPSPort default to 80 and 443.
	HTTPPort, HTTPSPort string
	Timeout             time.Duration

	once        sync.Once
	plain, safe Chain
	client      *http.Client
}

func (s *Site) load(ctx context.Context, t scan.Target) {
	s.once.Do(func() {
		timeout := s.Timeout
		if timeout == 0 {
			timeout = 10 * time.Second
		}
		s.client = &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					host, port, err := net.SplitHostPort(address)
					if err != nil {
						return nil, err
					}
					// The same address the other modules look at.
					if strings.EqualFold(host, t.Host) {
						host = t.Address()
					}
					return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, net.JoinHostPort(host, port))
				},
				// The certificate is judged by the tls module.
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10},
				ForceAttemptHTTP2: true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		s.plain = s.walk(ctx, t, start("http", t.Host, s.HTTPPort))
		s.safe = s.walk(ctx, t, start("https", t.Host, s.HTTPSPort))
	})
}

func start(scheme, host, port string) *url.URL {
	switch {
	case port != "":
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	return &url.URL{Scheme: scheme, Host: host, Path: "/"}
}

func (s *Site) walk(ctx context.Context, t scan.Target, u *url.URL) Chain {
	var c Chain
	for range maxHops {
		resp, body, err := s.get(ctx, u)
		if err != nil {
			c.Refused = errors.Is(err, syscall.ECONNREFUSED) && len(c.Hops) == 0
			c.Err = err
			return c
		}
		hop := Hop{URL: u, Status: resp.StatusCode, Header: resp.Header}
		if next, err := resp.Location(); err == nil && resp.StatusCode/100 == 3 {
			hop.Next = next
		}
		c.Hops = append(c.Hops, hop)
		if hop.Next == nil {
			c.Body = body
			return c
		}
		// Off the target: recorded, not followed.
		if !strings.EqualFold(hop.Next.Hostname(), t.Host) {
			return c
		}
		u = hop.Next
	}
	return c
}

func (s *Site) get(ctx context.Context, u *url.URL) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp, body, err
}

// errGone says that no web server listens at all.
var errGone = errors.New("no web server")

// page is the chain whose answer describes the site: HTTPS when there is one.
// An overloaded or rate-limiting server tells nothing about the site, so it is
// an error: no facts rather than wrong ones.
func (s *Site) page(ctx context.Context, t scan.Target) (Chain, finding.Endpoint, error) {
	s.load(ctx, t)
	c, ep := s.safe, finding.Endpoint{Port: 443, Scheme: "https"}
	if c.Refused {
		c, ep = s.plain, finding.Endpoint{Port: 80, Scheme: "http"}
		if c.Refused {
			return c, finding.Endpoint{Port: 443, Scheme: "https"}, errGone
		}
	}
	if c.Err != nil {
		return c, ep, c.Err
	}
	final := c.Final()
	if final == nil {
		return c, ep, errors.New("no response")
	}
	if final.Status == http.StatusTooManyRequests || final.Status >= 500 {
		return c, ep, fmt.Errorf("status %d", final.Status)
	}
	return c, ep, nil
}
