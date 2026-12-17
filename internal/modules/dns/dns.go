// Package dns records the DNS records of the target.
package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/samma-io/samma-basic-scanner/internal/finding"
	"github.com/samma-io/samma-basic-scanner/internal/normalize"
	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

// Module queries Servers ("ip:port"), by default the ones in resolv.conf.
type Module struct{ Servers []string }

func (Module) Name() string { return "dns" }

var noDMARC = finding.Check{
	ID: "SAMMA-BASIC-DNS-NO-DMARC", Severity: finding.Low,
	Title:       "Domain receives mail but has no DMARC record",
	Remediation: "Publish a TXT record on _dmarc.<domain> with a DMARC policy.",
}

func (m Module) Scan(ctx context.Context, t scan.Target) (scan.Result, error) {
	res := scan.Result{Facts: scan.Facts{}, Info: map[string]any{}}
	if net.ParseIP(t.Host) != nil {
		return res, nil
	}
	servers := m.Servers
	if len(servers) == 0 {
		conf, err := dns.ClientConfigFromFile("/etc/resolv.conf")
		if err != nil {
			return res, err
		}
		for _, s := range conf.Servers {
			servers = append(servers, net.JoinHostPort(s, conf.Port))
		}
	}

	ttls := map[string]uint32{}
	var errs []error
	// ask stores the answers under key; on failure the key stays out, so the
	// records are not reported as removed.
	ask := func(key, name string, qtype uint16, pick func(dns.RR) (string, bool)) {
		rrs, err := query(ctx, servers, name, qtype)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", key, err))
			return
		}
		values := []string{}
		for _, rr := range rrs {
			if v, ok := pick(rr); ok {
				values = append(values, v)
				ttls[key] = rr.Header().Ttl
			}
		}
		res.Facts[key] = values
	}

	ask("cname", t.Host, dns.TypeA, func(rr dns.RR) (string, bool) {
		c, ok := rr.(*dns.CNAME)
		if !ok {
			return "", false
		}
		return normalize.Hostname(c.Hdr.Name) + " -> " + normalize.Hostname(c.Target), true
	})
	ask("mx", t.Host, dns.TypeMX, func(rr dns.RR) (string, bool) {
		r, ok := rr.(*dns.MX)
		if !ok {
			return "", false
		}
		return fmt.Sprintf("%d %s", r.Preference, normalize.Hostname(r.Mx)), true
	})
	ask("ns", t.Host, dns.TypeNS, func(rr dns.RR) (string, bool) {
		r, ok := rr.(*dns.NS)
		if !ok {
			return "", false
		}
		return normalize.Hostname(r.Ns), true
	})
	txt := func(prefix string) func(dns.RR) (string, bool) {
		return func(rr dns.RR) (string, bool) {
			r, ok := rr.(*dns.TXT)
			if !ok {
				return "", false
			}
			v := strings.Join(r.Txt, "")
			return v, strings.HasPrefix(strings.ToLower(v), prefix)
		}
	}
	ask("txt", t.Host, dns.TypeTXT, txt(""))
	ask("spf", t.Host, dns.TypeTXT, txt("v=spf1"))
	ask("dmarc", "_dmarc."+t.Host, dns.TypeTXT, txt("v=dmarc1"))
	ask("caa", t.Host, dns.TypeCAA, func(rr dns.RR) (string, bool) {
		r, ok := rr.(*dns.CAA)
		if !ok {
			return "", false
		}
		return fmt.Sprintf("%d %s %s", r.Flag, r.Tag, r.Value), true
	})

	if len(res.Facts) == 0 {
		return res, errors.Join(errs...)
	}
	res.Info["ttl"] = ttls
	if len(errs) > 0 {
		res.Info["errors"] = errors.Join(errs...).Error()
	}
	if d, ok := res.Facts["dmarc"]; ok && len(d) == 0 && len(res.Facts["mx"]) > 0 {
		res.Problems = append(res.Problems, scan.Problem{Check: noDMARC, Evidence: "MX records present, _dmarc." + t.Host + " has none"})
	}
	return res, nil
}

// query returns the answer section. A name that does not exist is an empty
// answer; a resolver failure is an error.
func query(ctx context.Context, servers []string, name string, qtype uint16) ([]dns.RR, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qtype)
	msg.SetEdns0(1232, false)
	last := errors.New("no DNS server configured")
	for _, server := range servers {
		reply, _, err := (&dns.Client{Timeout: 3 * time.Second}).ExchangeContext(ctx, msg, server)
		if err == nil && reply.Truncated {
			reply, _, err = (&dns.Client{Net: "tcp", Timeout: 3 * time.Second}).ExchangeContext(ctx, msg, server)
		}
		if err != nil {
			last = err
			continue
		}
		if reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
			last = fmt.Errorf("%s", dns.RcodeToString[reply.Rcode])
			continue
		}
		return reply.Answer, nil
	}
	return nil, last
}
