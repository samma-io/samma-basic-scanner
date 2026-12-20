//go:build linux

package traceroute

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

const (
	basePort = 33434 // the classic traceroute port; +ttl keeps probes apart
	// sock_extended_err origins (linux/errqueue.h)
	originLocal = 1
	originICMP  = 2
)

// sendProbe sends one UDP datagram with a small TTL and reads the ICMP answer
// from the socket's error queue (IP_RECVERR). That needs no raw socket, so it
// works as an unprivileged user without NET_RAW.
func sendProbe(ctx context.Context, dst netip.Addr, ttl int, timeout time.Duration) (reply, error) {
	if !dst.Is4() {
		return reply{}, errors.New("traceroute supports IPv4 targets only")
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return reply{}, fmt.Errorf("socket: %w", err)
	}
	defer unix.Close(fd)
	for _, o := range []struct{ level, name int }{{unix.IPPROTO_IP, unix.IP_TTL}, {unix.IPPROTO_IP, unix.IP_RECVERR}} {
		v := 1
		if o.name == unix.IP_TTL {
			v = ttl
		}
		if err := unix.SetsockoptInt(fd, o.level, o.name, v); err != nil {
			return reply{}, fmt.Errorf("setsockopt: %w", err)
		}
	}
	if err := unix.Connect(fd, &unix.SockaddrInet4{Port: basePort + ttl, Addr: dst.As4()}); err != nil {
		return reply{}, fmt.Errorf("connect: %w", err)
	}
	start := time.Now()
	if _, err := unix.Write(fd, []byte("samma")); err != nil {
		return reply{}, fmt.Errorf("send: %w", err)
	}

	deadline := start.Add(timeout)
	for ctx.Err() == nil && time.Now().Before(deadline) {
		wait := min(time.Until(deadline), 100*time.Millisecond)
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLERR}}
		n, err := unix.Poll(fds, int(wait.Milliseconds())+1)
		if err != nil && !errors.Is(err, unix.EINTR) {
			return reply{}, fmt.Errorf("poll: %w", err)
		}
		if n == 0 || fds[0].Revents&unix.POLLERR == 0 {
			continue
		}
		oob := make([]byte, 512)
		_, oobn, _, _, err := unix.Recvmsg(fd, make([]byte, 64), oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return reply{}, fmt.Errorf("recvmsg: %w", err)
		}
		return parseError(oob[:oobn], dst, time.Since(start))
	}
	return reply{}, nil // silence: a star
}

// parseError reads the sock_extended_err and the offender address that follow
// it in an IP_RECVERR control message.
func parseError(oob []byte, dst netip.Addr, rtt time.Duration) (reply, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return reply{}, fmt.Errorf("control message: %w", err)
	}
	for _, m := range msgs {
		if m.Header.Level != unix.IPPROTO_IP || m.Header.Type != unix.IP_RECVERR || len(m.Data) < 16+8 {
			continue
		}
		errno := binary.NativeEndian.Uint32(m.Data[0:4])
		origin, icmpType, icmpCode := m.Data[4], m.Data[5], m.Data[6]
		if origin == originLocal {
			return reply{}, fmt.Errorf("send: %w", unix.Errno(errno))
		}
		if origin != originICMP {
			continue
		}
		from, ok := netip.AddrFromSlice(m.Data[16+4 : 16+8]) // sockaddr_in: family(2) port(2) addr(4)
		if !ok {
			continue
		}
		r := reply{From: from, RTT: rtt}
		if icmpType == 3 { // destination unreachable: the trace is over
			r.Done = true
			r.Reached = icmpCode == 3 && from == dst // port unreachable, from the target itself
		}
		return r, nil
	}
	return reply{}, errors.New("no ICMP answer in error queue")
}
