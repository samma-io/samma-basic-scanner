// Package ports finds open TCP ports with plain connects.
package ports

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/samma-io/samma-basic-scanner/internal/finding"
	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

// Default is the fixed list of ports looked at. Changing it changes the facts
// of every target, so treat it as part of the output contract.
var Default = []int{21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995,
	1433, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 11211, 27017}

var admin = []int{23, 445, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}

var adminOpen = finding.Check{
	ID: "SAMMA-BASIC-PORTS-ADMIN", Severity: finding.High,
	Title:       "Administration or database port is reachable",
	Remediation: "Close the port to the internet or restrict it to known addresses.",
}

// attempts per port: one lost packet must not read as a closed port.
const attempts = 3

// Module connects to Ports on the target.
type Module struct {
	Ports   []int
	Timeout time.Duration
}

func (Module) Name() string { return "ports" }

func (m Module) Scan(ctx context.Context, t scan.Target) (scan.Result, error) {
	list, timeout := m.Ports, m.Timeout
	if len(list) == 0 {
		list = Default
	}
	if timeout == 0 {
		timeout = 2 * time.Second
	}
	open := make([]bool, len(list))
	limit := make(chan struct{}, 10)
	var wg sync.WaitGroup
	for i, port := range list {
		wg.Add(1)
		limit <- struct{}{}
		go func() {
			defer func() { <-limit; wg.Done() }()
			open[i] = isOpen(ctx, net.JoinHostPort(t.Address(), strconv.Itoa(port)), timeout)
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return scan.Result{}, err
	}

	values, admins := []string{}, []string{}
	for i, port := range list {
		if !open[i] {
			continue
		}
		// Zero-padded so that the sorted list is also in port order.
		values = append(values, pad(port))
		if slices.Contains(admin, port) {
			admins = append(admins, strconv.Itoa(port))
		}
	}
	res := scan.Result{
		Facts: scan.Facts{"open": values},
		Info:  map[string]any{"checked": list},
	}
	if len(admins) > 0 {
		res.Problems = []scan.Problem{{Check: adminOpen, Evidence: "Open: " + strings.Join(admins, ", ")}}
	}
	return res, nil
}

func pad(port int) string {
	s := strconv.Itoa(port)
	return strings.Repeat("0", 5-len(s)) + s
}

func isOpen(ctx context.Context, address string, timeout time.Duration) bool {
	for range attempts {
		conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", address)
		if err == nil {
			conn.Close()
			return true
		}
		if errors.Is(err, syscall.ECONNREFUSED) || ctx.Err() != nil {
			return false
		}
	}
	return false
}
