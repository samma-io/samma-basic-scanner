package tls

import (
	"context"
	stdtls "crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"testing"

	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

func scanServer(t *testing.T, cfg *stdtls.Config) scan.Result {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	_, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(p)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	res, err := Module{Port: port, Roots: roots}.Scan(context.Background(),
		scan.Target{Host: "example.com", Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestSurveyFindsExactlyWhatTheServerAccepts(t *testing.T) {
	res := scanServer(t, &stdtls.Config{
		MinVersion: stdtls.VersionTLS12, MaxVersion: stdtls.VersionTLS12,
		CipherSuites: []uint16{stdtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, stdtls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
	})
	facts, _ := scan.Canonical(res.Facts)
	if !slices.Equal(facts["protocols"], []string{"TLSv1.2"}) {
		t.Fatalf("protocols %q", facts["protocols"])
	}
	want := []string{
		"TLSv1.2 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		"TLSv1.2 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	}
	if !slices.Equal(facts["ciphers"], want) {
		t.Fatalf("ciphers %q", facts["ciphers"])
	}
	if !slices.Equal(facts["cert_trust"], []string{"trusted"}) || len(res.Problems) != 0 {
		t.Fatalf("trust %q problems %+v", facts["cert_trust"], res.Problems)
	}
}

func TestSurveyTLS13AndLegacy(t *testing.T) {
	res := scanServer(t, &stdtls.Config{MinVersion: stdtls.VersionTLS10,
		CipherSuites: []uint16{stdtls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA}})
	facts, _ := scan.Canonical(res.Facts)
	if !slices.Equal(facts["protocols"], []string{"TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"}) {
		t.Fatalf("protocols %q", facts["protocols"])
	}
	var ids []string
	for _, p := range res.Problems {
		ids = append(ids, p.Check.ID)
	}
	for _, id := range []string{"SAMMA-BASIC-TLS-LEGACY-PROTOCOL", "SAMMA-BASIC-TLS-WEAK-CIPHER"} {
		if !slices.Contains(ids, id) {
			t.Errorf("missing %s in %v", id, ids)
		}
	}
}
