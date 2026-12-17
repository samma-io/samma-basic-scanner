// Package ssh records the SSH banner and host keys. It never authenticates.
package ssh

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/samma-io/samma-basic-scanner/internal/finding"
	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

// keyTypes are asked for one at a time, as a server may hold several.
var keyTypes = [][]string{
	{ssh.KeyAlgoED25519},
	{ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521},
	{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA},
}

// Module looks at Port (default 22).
type Module struct {
	Port    int
	Timeout time.Duration
}

func (Module) Name() string { return "ssh" }

// banner keeps what the server says before the key exchange.
type banner struct {
	net.Conn
	seen []byte
}

func (b *banner) Read(p []byte) (int, error) {
	n, err := b.Conn.Read(p)
	if len(b.seen) < 1024 {
		b.seen = append(b.seen, p[:n]...)
	}
	return n, err
}

func (b *banner) line() string {
	for _, l := range bytes.Split(b.seen, []byte("\n")) {
		if s := strings.TrimSpace(string(l)); strings.HasPrefix(s, "SSH-") {
			return s
		}
	}
	return ""
}

var errGotKey = errors.New("host key received")

func (m Module) Scan(ctx context.Context, t scan.Target) (scan.Result, error) {
	port, timeout := m.Port, m.Timeout
	if port == 0 {
		port = 22
	}
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	address := net.JoinHostPort(t.Address(), strconv.Itoa(port))
	res := scan.Result{Endpoint: finding.Endpoint{Port: port, Scheme: "ssh"}, Facts: scan.Facts{}, Info: map[string]any{}}

	keys, banners := []string{}, []string{}
	complete := true
	for _, algorithms := range keyTypes {
		conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", address)
		if errors.Is(err, syscall.ECONNREFUSED) {
			res.Facts["banner"], res.Facts["host_keys"] = []string{}, []string{}
			return res, nil
		}
		if err != nil {
			return res, err
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		b := &banner{Conn: conn}
		got := false
		_, _, _, err = ssh.NewClientConn(b, address, &ssh.ClientConfig{
			User:              "samma",
			HostKeyAlgorithms: algorithms,
			HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
				got = true
				keys = append(keys, key.Type()+" "+ssh.FingerprintSHA256(key))
				return errGotKey
			},
		})
		conn.Close()
		if line := b.line(); line != "" {
			banners = append(banners, line)
		}
		var none *ssh.AlgorithmNegotiationError
		if !got && !errors.As(err, &none) {
			complete = false
			res.Info["error"] = err.Error()
		}
	}
	if len(banners) > 0 {
		res.Facts["banner"] = banners
	}
	// A key we could not ask for would read as a key that was removed.
	if complete {
		res.Facts["host_keys"] = keys
	}
	if len(res.Facts) == 0 {
		return res, errors.New("no SSH answer")
	}
	return res, nil
}
