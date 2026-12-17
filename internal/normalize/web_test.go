package normalize

import (
	"net/url"
	"testing"
)

func TestPath(t *testing.T) {
	for in, want := range map[string]string{
		"/js/app.3f9a1c.js":                                 "/js/app.*.js",
		"/js/jquery-3.7.1.min.js":                           "/js/jquery-3.7.1.min.js",
		"/js/bootstrap5.bundle.js":                          "/js/bootstrap5.bundle.js",
		"/assets/index-BxKqRdZm.js":                         "/assets/index-*.js",
		"/_next/static/chunks/4bd1b696-c023c6e3521b1417.js": "/_next/static/chunks/*.js",
		"/_next/static/chunks/turbopack-0v7xq.js":           "/_next/static/chunks/*.js",
		"/b/123e4567-e89b-12d3-a456-426614174000/main.js":   "/b/*/main.js",
		"/static/v1699999999/app.js":                        "/static/v1699999999/app.js",
		"/static/1699999999/app.js":                         "/static/*/app.js",
		"/gtag/js":                                          "/gtag/js",
		"":                                                  "/",
	} {
		if got := Path(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestURLAndHeader(t *testing.T) {
	u, _ := url.Parse("https://CDN.example.com/a.js?v=123#x")
	if got := URL(u); got != "https://cdn.example.com/a.js" {
		t.Error(got)
	}
	if got := Header("script-src 'self'   'nonce-r4nd0m=='"); got != "script-src 'self' 'nonce-*'" {
		t.Error(got)
	}
}
