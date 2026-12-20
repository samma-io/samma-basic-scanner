package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/netip"
	"reflect"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/samma-io/samma-basic-scanner/internal/finding"
	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

func TestBannerAndHostKey(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{NoClientAuth: true, ServerVersion: "SSH-2.0-Test_1.0"}
	config.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _, _, _ = ssh.NewServerConn(conn, config)
			}()
		}
	}()

	res, err := Module{Port: l.Addr().(*net.TCPAddr).Port}.Scan(context.Background(),
		scan.Target{Host: "x", Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})
	if err != nil {
		t.Fatal(err)
	}
	facts, _ := scan.Canonical(res.Facts)
	want := scan.Facts{
		"banner":    {"SSH-2.0-Test_1.0"},
		"host_keys": {"ssh-ed25519 " + ssh.FingerprintSHA256(signer.PublicKey())},
	}
	if !reflect.DeepEqual(facts, want) {
		t.Fatalf("got %q (%v)", facts, res.Info)
	}
}

func TestProblems(t *testing.T) {
	ep := finding.Endpoint{Port: 22, Scheme: "ssh"}
	ids := func(line string) []string {
		var out []string
		for _, p := range problems(line, ep) {
			out = append(out, p.Check.ID)
		}
		return out
	}
	for line, want := range map[string][]string{
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3": nil,
		"SSH-2.0-OpenSSH_7.4":            {"SAMMA-BASIC-SSH-VERSION-OUTDATED"},
		"SSH-1.5-Foo":                    {"SAMMA-BASIC-SSH-PROTOCOL-V1"},
		"SSH-1.99-OpenSSH_3.9p1":         {"SAMMA-BASIC-SSH-PROTOCOL-V1", "SAMMA-BASIC-SSH-VERSION-OUTDATED"},
		"SSH-2.0-dropbear_2022.83":       nil,
		"HTTP/1.1 400 Bad Request":       nil,
	} {
		if got := ids(line); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %v, want %v", line, got, want)
		}
	}
}
