// Command basic-scanner scans one TARGET and emits samma.io/scan/v2 messages.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/samma-io/samma-basic-scanner/internal/finding"
	"github.com/samma-io/samma-basic-scanner/internal/modules/dns"
	"github.com/samma-io/samma-basic-scanner/internal/modules/ip"
	"github.com/samma-io/samma-basic-scanner/internal/modules/ports"
	sshmod "github.com/samma-io/samma-basic-scanner/internal/modules/ssh"
	"github.com/samma-io/samma-basic-scanner/internal/modules/tls"
	"github.com/samma-io/samma-basic-scanner/internal/modules/traceroute"
	"github.com/samma-io/samma-basic-scanner/internal/modules/web"
	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

// version is set at build time.
var version = "dev"

const (
	exitFailed   = 1
	exitNoTarget = 2
	exitTimedOut = 128 + int(syscall.SIGTERM)
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	site := &web.Site{}
	modules := []scan.Module{
		dns.Module{}, ip.Module{}, ports.Module{}, sshmod.Module{}, tls.Module{}, traceroute.Module{},
		web.Redirects{Site: site}, web.Headers{Site: site}, web.Cookies{Site: site}, web.Content{Site: site}, web.Fingerprint{Site: site},
	}
	os.Exit(run(ctx, os.Getenv, os.Stdout, modules))
}

func run(ctx context.Context, getenv func(string) string, stdout io.Writer, modules []scan.Module) int {
	target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(getenv("TARGET")), "."))
	if target == "" {
		fmt.Fprintln(os.Stderr, "ERROR: TARGET environment variable is required")
		return exitNoTarget
	}
	or := func(k, def string) string {
		if v := getenv(k); v != "" {
			return v
		}
		return def
	}
	runID := getenv("SAMMA_RUN_ID")
	if runID == "" {
		runID, _ = os.Hostname()
	}
	var tags []string
	for _, t := range strings.Split(or("SAMMA_IO_TAGS", "scanner"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			tags = append(tags, t)
		}
	}
	meta := finding.Meta{
		Target: target, RunID: runID, Version: version,
		ScannerName: or("SAMMA_IO_SCANNER", finding.Scanner),
		ID:          or("SAMMA_IO_ID", "1234"), JSON: or("SAMMA_IO_JSON", "{}"), Tags: tags,
	}
	emitter := finding.Emitter{Publishers: finding.PublishersFromEnv(getenv, stdout)}

	started := time.Now()
	count := 0
	outcome, reason, code := finding.Succeeded, "", 0

	awaitEgress(ctx, getenv("NATS_URL"))
	err := func() error {
		addrs, err := ip.Resolve(ctx, target)
		if err != nil {
			return fmt.Errorf("could not resolve %s: %w", target, err)
		}
		failed, total, err := scan.Modules(ctx, scan.Target{Host: target, Addrs: addrs}, modules,
			func(c finding.Check, ep finding.Endpoint, evidence string, raw map[string]any) error {
				if err := emitter.Emit(meta.Finding(c, ep, evidence, raw, time.Now())); err != nil {
					return fmt.Errorf("publish: %w", err)
				}
				count++
				return nil
			})
		if err != nil {
			return err
		}
		reason = strings.Join(failed, "; ")
		if total > 0 && len(failed) == total {
			return errors.New(reason)
		}
		return nil
	}()
	switch {
	case ctx.Err() != nil:
		outcome, reason, code = finding.TimedOut, "SIGTERM received", exitTimedOut
	case err != nil:
		outcome, reason, code = finding.Failed, err.Error(), exitFailed
	}

	if err := errors.Join(emitter.Emit(meta.Run(outcome, reason, started, time.Now(), count)), emitter.Close()); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR: could not publish the run message:", err)
		code = exitFailed
	}
	// Tells a log-shipping sidecar that the scan is over; /out may not exist.
	_ = os.WriteFile(filepath.Join(or("OUT_DIR", "/out"), "die"), []byte("time to die"), 0o644)
	return code
}

// awaitEgress waits until NATS can be reached: some NetworkPolicy controllers
// refuse a new pod's connections for a moment, which would read as closed ports.
func awaitEgress(ctx context.Context, natsURL string) {
	u, err := url.Parse(strings.Split(natsURL, ",")[0])
	if err != nil || u.Hostname() == "" {
		return
	}
	port := u.Port()
	if port == "" {
		port = "4222"
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}
