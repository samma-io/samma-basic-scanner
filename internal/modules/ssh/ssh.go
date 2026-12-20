// Package ssh records the SSH banner and host keys. It never authenticates.
package ssh

import (
	"bytes"
	"context"
	"errors"
	"net"
	"regexp"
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

// openSSHMinMajor: OpenSSH releases older than this are out of upstream support.
const openSSHMinMajor = 8

var (
	// SSH-<protoversion>-<softwareversion> [comment] (RFC 4253 section 4.2)
	bannerRE  = regexp.MustCompile(`^SSH-([0-9.]+)-(\S+)`)
	openSSHRE = regexp.MustCompile(`OpenSSH_(\d+)\.(\d+)`)

	protocolV1 = finding.Check{
		ID: "SAMMA-BASIC-SSH-PROTOCOL-V1", Severity: finding.High,
		Title:       "SSH protocol version 1 is offered",
		Remediation: "Disable SSH protocol 1 (Protocol 2 in sshd_config, or upgrade to a server that only speaks protocol 2).",
	}
	outdated = finding.Check{
		ID: "SAMMA-BASIC-SSH-VERSION-OUTDATED", Severity: finding.Medium,
		Title:       "Outdated OpenSSH version in banner",
		Remediation: "Upgrade OpenSSH to a supported release (8.x or newer) or restrict SSH to trusted networks.",
	}
)

// problems classifies a banner line the way the Python ssh-banner-scanner did.
func problems(line string, ep finding.Endpoint) []scan.Problem {
	m := bannerRE.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	var out []scan.Problem
	if strings.HasPrefix(m[1], "1.") { // includes 1.99, which still speaks protocol 1
		out = append(out, scan.Problem{Check: protocolV1, Endpoint: ep, Evidence: "banner announces protocol " + m[1] + ": " + line})
	}
	if o := openSSHRE.FindStringSubmatch(m[2]); o != nil {
		if major, _ := strconv.Atoi(o[1]); major < openSSHMinMajor {
			out = append(out, scan.Problem{Check: outdated, Endpoint: ep, Evidence: "OpenSSH " + o[1] + "." + o[2] + " in banner: " + line})
		}
	}
	return out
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
		res.Problems = problems(banners[0], res.Endpoint)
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
