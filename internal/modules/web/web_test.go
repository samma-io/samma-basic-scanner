package web

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

func target() scan.Target {
	return scan.Target{Host: "site.test", Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
}

func port(t *testing.T, s *httptest.Server) string {
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Port()
}

// Every response differs in nonce, cookie value, cookie suffix and bundle
// name; the facts of two scans must not.
func TestFactsAreStableAcrossResponses(t *testing.T) {
	var n atomic.Int64
	safe := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := n.Add(1)
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Security-Policy", fmt.Sprintf("script-src 'nonce-%d'", i))
		w.Header().Set("Server", "nginx/1.27.0")
		http.SetCookie(w, &http.Cookie{Name: fmt.Sprintf("sess_%08xab12", i), Value: "secret-value", Secure: true})
		fmt.Fprintf(w, `<html><head><title>t%d</title>
<script src="/_next/static/chunks/%08xaa.js"></script>
<script src="https://cdn.other.test/lib.js?cb=%d"></script>
<link rel="stylesheet" href="/css/main.css"></head><body><script>var a=%d</script></body></html>`, i, i, i, i)
	}))
	defer safe.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.test/x?t=1", http.StatusMovedPermanently)
	}))
	defer plain.Close()

	run := func() (map[string]scan.Facts, []string) {
		site := &Site{HTTPPort: port(t, plain), HTTPSPort: port(t, safe)}
		facts, problems := map[string]scan.Facts{}, []string{}
		for _, m := range []scan.Module{Redirects{site}, Headers{site}, Cookies{site}, Content{site}} {
			res, err := m.Scan(context.Background(), target())
			if err != nil {
				t.Fatalf("%s: %v", m.Name(), err)
			}
			facts[m.Name()], _ = scan.Canonical(res.Facts)
			for _, p := range res.Problems {
				problems = append(problems, p.Check.ID)
				if strings.Contains(p.Evidence, "secret-value") {
					t.Error("cookie value in evidence")
				}
			}
			if strings.Contains(fmt.Sprint(res.Facts, res.Info), "secret-value") {
				t.Error("cookie value in " + m.Name())
			}
		}
		return facts, problems
	}
	first, problems := run()
	second, _ := run()
	// The servers' ports differ from 80 and 443 but are the same in both runs.
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("not stable:\n%v\n%v", first, second)
	}
	want := []string{"sess_*; Secure"}
	if !reflect.DeepEqual(first["cookies"]["cookies"], want) {
		t.Errorf("cookies %q", first["cookies"]["cookies"])
	}
	if !reflect.DeepEqual(first["web"]["script_origins"], []string{"https://cdn.other.test"}) {
		t.Errorf("origins %q", first["web"]["script_origins"])
	}
	for _, id := range []string{"SAMMA-BASIC-HEADERS-NO-HSTS", "SAMMA-BASIC-HEADERS-VERSION-BANNER",
		"SAMMA-BASIC-COOKIES-FLAGS", "SAMMA-BASIC-WEB-NO-SRI"} {
		if !slices.Contains(problems, id) {
			t.Errorf("missing %s in %v", id, problems)
		}
	}
}

func closed(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, p, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	return p
}

func TestNoServerIsEmptyAndServerErrorIsUnknown(t *testing.T) {
	gone := &Site{HTTPPort: closed(t), HTTPSPort: closed(t)}
	res, err := Headers{gone}.Scan(context.Background(), target())
	if err != nil || len(res.Facts["server"]) != 0 || res.Facts["server"] == nil {
		t.Fatalf("gone: %v %v", res.Facts, err)
	}

	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer bad.Close()
	site := &Site{HTTPPort: closed(t), HTTPSPort: port(t, bad)}
	for _, m := range []scan.Module{Headers{site}, Cookies{site}, Content{site}} {
		if res, err := m.Scan(context.Background(), target()); err == nil {
			t.Errorf("%s: a 503 must give no facts, got %v", m.Name(), res.Facts)
		}
	}
}

func TestReferrerAndPermissionsPolicy(t *testing.T) {
	ids := func(set map[string]string) []string {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for k, v := range set {
				w.Header().Set(k, v)
			}
		}))
		defer s.Close()
		res, err := Headers{&Site{HTTPPort: "1", HTTPSPort: port(t, s)}}.Scan(context.Background(), target())
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, p := range res.Problems {
			if strings.Contains(p.Check.ID, "REFERRER") || strings.Contains(p.Check.ID, "PERMISSIONS") {
				out = append(out, p.Check.ID)
			}
		}
		return out
	}
	if got := ids(nil); !reflect.DeepEqual(got, []string{"SAMMA-BASIC-HEADERS-NO-REFERRER-POLICY", "SAMMA-BASIC-HEADERS-NO-PERMISSIONS-POLICY"}) {
		t.Fatalf("missing: %v", got)
	}
	if got := ids(map[string]string{"Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=()"}); len(got) != 0 {
		t.Fatalf("present: %v", got)
	}
}

func TestFingerprintNamesTheServerAndIsStable(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.27.5")
		w.Header().Set("X-Powered-By", "Express")
		http.SetCookie(w, &http.Cookie{Name: "sess", Value: "secret"})
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `<html><head><title>x</title><meta name="generator" content="WordPress 6.5.2"></head></html>`)
	}))
	defer s.Close()
	run := func() scan.Result {
		res, err := Fingerprint{Site: &Site{HTTPPort: "1", HTTPSPort: port(t, s)}}.Scan(context.Background(), target())
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	a, b := run(), run()
	want := []string{"express", "nginx@1.27.5", "wordpress@6.5.2"}
	if !reflect.DeepEqual(a.Facts["technologies"], want) || !reflect.DeepEqual(a.Facts, b.Facts) {
		t.Fatalf("got %v and %v, want %v", a.Facts, b.Facts, want)
	}
}
