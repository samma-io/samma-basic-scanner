//go:build !linux

package traceroute

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

func sendProbe(context.Context, netip.Addr, int, time.Duration) (reply, error) {
	return reply{}, errors.New("traceroute needs Linux")
}
