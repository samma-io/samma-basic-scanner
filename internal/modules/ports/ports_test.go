package ports

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"testing"

	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

func TestOpenAndClosed(t *testing.T) {
	open, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a, b := open.Addr().(*net.TCPAddr).Port, closed.Addr().(*net.TCPAddr).Port
	closed.Close()

	res, err := Module{Ports: []int{a, b}}.Scan(context.Background(),
		scan.Target{Host: "x", Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{pad(a)}; !reflect.DeepEqual(res.Facts["open"], want) {
		t.Fatalf("open %q want %q", res.Facts["open"], want)
	}
}
