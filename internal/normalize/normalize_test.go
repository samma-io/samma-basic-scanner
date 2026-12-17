package normalize

import (
	"net/netip"
	"slices"
	"testing"
)

func TestSet(t *testing.T) {
	if got := Set([]string{"b", " a", "b", ""}); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("got %q", got)
	}
	if got := Set(nil); got == nil || len(got) != 0 {
		t.Fatalf("empty must be a non-nil list, got %#v", got)
	}
}

func TestPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.77": "192.0.2.0/24", "::ffff:192.0.2.77": "192.0.2.0/24",
		"2001:db8:1:2::3": "2001:db8:1::/48",
	} {
		if got := Prefix(netip.MustParseAddr(in)); got != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
}
