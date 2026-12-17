// Package tls records which protocols and ciphers a server accepts and what
// certificate it presents.
package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/samma-io/samma-basic-scanner/internal/finding"
	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

// Module surveys the TLS service on Port (default 443).
type Module struct {
	Port    int
	Timeout time.Duration
	// Roots are the trusted authorities; nil means the system's.
	Roots *x509.CertPool
}

func (Module) Name() string { return "tls" }

func check(id, severity, title, fix string) finding.Check {
	return finding.Check{ID: "SAMMA-BASIC-TLS-" + id, Severity: severity, Title: title, Remediation: fix}
}

var (
	expired  = check("EXPIRED", finding.Critical, "Certificate has expired", "Renew the certificate.")
	expiring = check("EXPIRING", finding.Medium, "Certificate expires within 21 days", "Renew the certificate and check automatic renewal.")
	untrust  = check("UNTRUSTED", finding.High, "Certificate chain is not trusted", "Serve a certificate from a trusted authority with its full chain.")
	mismatch = check("NAME-MISMATCH", finding.High, "Certificate does not cover the host name", "Issue a certificate that names the host.")
	weakKey  = check("WEAK-KEY", finding.Medium, "Certificate key is too small", "Use an RSA key of 2048 bits or more, or ECDSA.")
	legacy   = check("LEGACY-PROTOCOL", finding.Medium, "Server accepts an old protocol version", "Allow TLS 1.2 and 1.3 only.")
	weak     = check("WEAK-CIPHER", finding.Medium, "Server accepts a weak cipher suite", "Disable NULL, export, anonymous, RC4, DES and 3DES suites.")
)

var versions = []struct {
	id   uint16
	name string
}{{verSSL30, "SSLv3"}, {verTLS10, "TLSv1.0"}, {verTLS11, "TLSv1.1"}, {verTLS12, "TLSv1.2"}, {verTLS13, "TLSv1.3"}}

func (m Module) Scan(ctx context.Context, t scan.Target) (scan.Result, error) {
	port, timeout := m.Port, m.Timeout
	if port == 0 {
		port = 443
	}
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	address := net.JoinHostPort(t.Address(), strconv.Itoa(port))
	serverName := t.Host
	if net.ParseIP(serverName) != nil {
		serverName = ""
	}
	ep := finding.Endpoint{Port: port, Scheme: "tls"}
	res := scan.Result{Endpoint: ep, Facts: scan.Facts{}, Info: map[string]any{}}

	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", address)
	if errors.Is(err, syscall.ECONNREFUSED) {
		res.Facts["protocols"] = []string{} // nothing listens: TLS is gone
		return res, nil
	}
	if err != nil {
		return res, err
	}
	conn.Close()

	protocols, ciphers, weakFound := []string{}, []string{}, []string{}
	complete := true
	for _, v := range versions {
		accepted, err := survey(ctx, address, serverName, v.id, timeout)
		if err != nil {
			complete = false
			res.Info["survey_error"] = v.name + ": " + err.Error()
			continue
		}
		if len(accepted) == 0 {
			continue
		}
		protocols = append(protocols, v.name)
		for _, id := range accepted {
			name := suiteName(id)
			ciphers = append(ciphers, v.name+" "+name)
			if isWeak(name) {
				weakFound = append(weakFound, v.name+" "+name)
			}
		}
	}
	// A survey with a hole in it would read as removed protocols.
	if complete {
		res.Facts["protocols"] = protocols
		res.Facts["ciphers"] = ciphers
	}
	old := slices.DeleteFunc(slices.Clone(protocols), func(p string) bool { return p == "TLSv1.2" || p == "TLSv1.3" })
	if len(old) > 0 {
		res.Problems = append(res.Problems, scan.Problem{Check: legacy, Endpoint: ep, Evidence: "Accepted: " + strings.Join(old, ", ")})
	}
	if len(weakFound) > 0 {
		slices.Sort(weakFound)
		res.Problems = append(res.Problems, scan.Problem{Check: weak, Endpoint: ep, Evidence: strings.Join(weakFound, ", ")})
	}

	if err := m.certificate(ctx, address, serverName, t.Host, timeout, ep, &res); err != nil {
		res.Info["certificate_error"] = err.Error()
	}
	if len(res.Facts) == 0 {
		return res, fmt.Errorf("could not read the TLS service: %v", res.Info["survey_error"])
	}
	return res, nil
}

// survey lists the suites a server accepts for one version by offering all of
// them, removing the one it picks and asking again.
func survey(ctx context.Context, address, serverName string, version uint16, timeout time.Duration) ([]uint16, error) {
	table := suites
	if version == verTLS13 {
		table = suites13
	}
	offer := slices.Sorted(maps.Keys(table))
	var accepted []uint16
	for len(offer) > 0 {
		got, suite, err := probe(ctx, address, serverName, version, offer, timeout)
		if errors.Is(err, errRefused) {
			break
		}
		if err != nil {
			return nil, err
		}
		i := slices.Index(offer, suite)
		if got != version || i < 0 {
			break
		}
		accepted = append(accepted, suite)
		offer = slices.Delete(offer, i, i+1)
	}
	return accepted, nil
}

func isWeak(name string) bool {
	for _, mark := range []string{"_NULL_", "EXPORT", "_anon_", "_RC4_", "_DES_", "_3DES_", "_DES40_"} {
		if strings.Contains(name, mark) {
			return true
		}
	}
	return false
}

// certificate handshakes once more with crypto/tls to read the chain.
func (m Module) certificate(ctx context.Context, address, serverName, host string, timeout time.Duration, ep finding.Endpoint, res *scan.Result) error {
	var all []uint16
	for _, s := range append(stdtls.CipherSuites(), stdtls.InsecureCipherSuites()...) {
		all = append(all, s.ID)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := stdtls.Dialer{Config: &stdtls.Config{
		ServerName: serverName,
		// The chain is checked below; a bad certificate must still be read.
		InsecureSkipVerify: true,
		MinVersion:         stdtls.VersionTLS10,
		CipherSuites:       all,
		NextProtos:         []string{"h2", "http/1.1"},
	}}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	defer conn.Close()
	state := conn.(*stdtls.Conn).ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return errors.New("no certificate")
	}
	leaf := state.PeerCertificates[0]

	sans := append([]string{}, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, ip.String())
	}
	kind, size := keyOf(leaf)
	sum := sha256.Sum256(leaf.Raw)
	alpn := []string{}
	if state.NegotiatedProtocol != "" {
		alpn = append(alpn, state.NegotiatedProtocol)
	}

	pool := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		pool.AddCert(c)
	}
	// Judged at a time inside the validity period, so that trust and expiry
	// are reported separately.
	at := time.Now()
	if at.After(leaf.NotAfter) {
		at = leaf.NotAfter.Add(-time.Minute)
	}
	trust := "trusted"
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: m.Roots, Intermediates: pool, CurrentTime: at}); err != nil {
		trust = "untrusted"
		res.Problems = append(res.Problems, scan.Problem{Check: untrust, Endpoint: ep, Evidence: err.Error()})
	}

	res.Facts["alpn"] = alpn
	res.Facts["cert_issuer"] = []string{leaf.Issuer.String()}
	res.Facts["cert_names"] = sans
	res.Facts["cert_key"] = []string{fmt.Sprintf("%s %d", kind, size)}
	res.Facts["cert_sha256"] = []string{hex.EncodeToString(sum[:])}
	res.Facts["cert_trust"] = []string{trust}

	days := int(time.Until(leaf.NotAfter).Hours() / 24)
	until := leaf.NotAfter.UTC().Format(time.RFC3339)
	res.Info["not_after"] = until
	res.Info["days_left"] = days
	res.Info["serial"] = leaf.SerialNumber.String()
	res.Info["subject"] = leaf.Subject.String()

	switch {
	case time.Now().After(leaf.NotAfter):
		res.Problems = append(res.Problems, scan.Problem{Check: expired, Endpoint: ep, Evidence: "Expired " + until})
	case days < 21:
		res.Problems = append(res.Problems, scan.Problem{Check: expiring, Endpoint: ep, Evidence: fmt.Sprintf("Expires %s (%d days)", until, days)})
	}
	if err := leaf.VerifyHostname(host); err != nil {
		res.Problems = append(res.Problems, scan.Problem{Check: mismatch, Endpoint: ep, Evidence: err.Error()})
	}
	if kind == "RSA" && size < 2048 {
		res.Problems = append(res.Problems, scan.Problem{Check: weakKey, Endpoint: ep, Evidence: fmt.Sprintf("RSA %d bits", size)})
	}
	return nil
}

func keyOf(c *x509.Certificate) (string, int) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	}
	return "unknown", 0
}
