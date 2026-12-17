package dns

import (
	"context"
	"net"
	"reflect"
	"testing"

	"github.com/miekg/dns"

	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

// A record type the resolver fails on must be missing, not empty.
func TestFailedQueryIsUnknownAndNoRecordIsEmpty(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(r)
		switch r.Question[0].Qtype {
		case dns.TypeMX:
			for _, s := range []string{"example.test. 60 IN MX 20 B.example.test.", "example.test. 60 IN MX 10 a.example.test."} {
				rr, _ := dns.NewRR(s)
				reply.Answer = append(reply.Answer, rr)
			}
		case dns.TypeCAA:
			reply.Rcode = dns.RcodeServerFailure
		}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()

	res, err := Module{Servers: []string{pc.LocalAddr().String()}}.Scan(context.Background(), scan.Target{Host: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	facts, _ := scan.Canonical(res.Facts)
	if !reflect.DeepEqual(facts["mx"], []string{"10 a.example.test", "20 b.example.test"}) {
		t.Errorf("mx %q", facts["mx"])
	}
	if v, ok := facts["ns"]; !ok || len(v) != 0 {
		t.Errorf("ns must be present and empty: %q %v", v, ok)
	}
	if _, ok := facts["caa"]; ok {
		t.Error("caa failed, so it must be missing")
	}
	if len(res.Problems) != 1 {
		t.Errorf("expected the no-DMARC problem, got %+v", res.Problems)
	}
}
