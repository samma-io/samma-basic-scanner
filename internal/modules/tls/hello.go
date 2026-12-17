package tls

// The survey speaks just enough TLS to send a ClientHello and read the
// ServerHello. Go's crypto/tls cannot offer the weak suites we are looking for.

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"syscall"
	"time"
)

const (
	verSSL30 uint16 = 0x0300
	verTLS10 uint16 = 0x0301
	verTLS11 uint16 = 0x0302
	verTLS12 uint16 = 0x0303
	verTLS13 uint16 = 0x0304
)

// errRefused: the server will not speak this version with these suites.
var errRefused = errors.New("handshake refused")

type vec struct{ b []byte }

func (v *vec) u8(x byte)               { v.b = append(v.b, x) }
func (v *vec) u16(x uint16)            { v.b = binary.BigEndian.AppendUint16(v.b, x) }
func (v *vec) raw(x []byte)            { v.b = append(v.b, x...) }
func (v *vec) vec8(x []byte)           { v.u8(byte(len(x))); v.raw(x) }
func (v *vec) vec16(x []byte)          { v.u16(uint16(len(x))); v.raw(x) }
func (v *vec) ext(id uint16, x []byte) { v.u16(id); v.vec16(x) }

func u16s(values ...uint16) []byte {
	var v vec
	for _, x := range values {
		v.u16(x)
	}
	return v.b
}

func list16(body []byte) []byte { var v vec; v.vec16(body); return v.b }

func clientHello(version uint16, offer []uint16, serverName string) ([]byte, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}

	var ext vec
	if serverName != "" {
		var name vec
		name.u8(0)
		name.vec16([]byte(serverName))
		ext.ext(0x0000, list16(name.b))
	}
	if version > verSSL30 {
		ext.ext(0x000a, list16(u16s(0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101))) // groups
		ext.ext(0x000b, []byte{1, 0})                                                 // uncompressed points
		ext.ext(0xff01, []byte{0})                                                    // secure renegotiation
		ext.ext(0x000d, list16(u16s(0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806,
			0x0401, 0x0501, 0x0601, 0x0201, 0x0203, 0x0202)))
	}
	legacy := version
	var sessionID []byte
	if version == verTLS13 {
		legacy = verTLS12
		sessionID = random
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		var share vec
		share.u16(0x001d)
		share.vec16(key.PublicKey().Bytes())
		ext.ext(0x002b, []byte{2, 0x03, 0x04})
		ext.ext(0x002d, []byte{1, 1})
		ext.ext(0x0033, list16(share.b))
	}

	var body vec
	body.u16(legacy)
	body.raw(random)
	body.vec8(sessionID)
	body.vec16(u16s(offer...))
	body.vec8([]byte{0})
	body.vec16(ext.b)

	var hs vec
	hs.u8(1) // client_hello
	hs.u8(0)
	hs.vec16(body.b)

	var record vec
	record.u8(22)
	record.u16(min(legacy, verTLS10))
	record.vec16(hs.b)
	return record.b, nil
}

// probe sends one ClientHello and returns the version and suite the server
// picked. errRefused is an answer; any other error means we could not tell.
func probe(ctx context.Context, address, serverName string, version uint16, offer []uint16, timeout time.Duration) (uint16, uint16, error) {
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", address)
	if err != nil {
		return 0, 0, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return 0, 0, err
	}
	hello, err := clientHello(version, offer, serverName)
	if err != nil {
		return 0, 0, err
	}
	if _, err := conn.Write(hello); err != nil {
		return 0, 0, refusal(err)
	}

	var handshake []byte
	for {
		header := make([]byte, 5)
		if _, err := io.ReadFull(conn, header); err != nil {
			return 0, 0, refusal(err)
		}
		if header[0] != 22 { // an alert, or not TLS at all
			return 0, 0, errRefused
		}
		record := make([]byte, binary.BigEndian.Uint16(header[3:]))
		if _, err := io.ReadFull(conn, record); err != nil {
			return 0, 0, refusal(err)
		}
		handshake = append(handshake, record...)
		if len(handshake) >= 4 {
			n := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			if len(handshake) >= 4+n {
				return serverHello(handshake[:4+n])
			}
		}
		if len(handshake) > 1<<16 {
			return 0, 0, errRefused
		}
	}
}

// refusal tells a server that hung up on us from a network that is silent.
func refusal(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return errRefused
	}
	return err
}

func serverHello(msg []byte) (uint16, uint16, error) {
	// type(1) length(3) version(2) random(32) session_id(1+n) suite(2) compression(1) extensions
	if len(msg) < 39 || msg[0] != 2 {
		return 0, 0, errRefused
	}
	version := binary.BigEndian.Uint16(msg[4:])
	p := 39 + int(msg[38])
	if len(msg) < p+3 {
		return 0, 0, errRefused
	}
	suite := binary.BigEndian.Uint16(msg[p:])
	p += 3
	if len(msg) >= p+2 {
		for p += 2; len(msg) >= p+4; {
			id, n := binary.BigEndian.Uint16(msg[p:]), int(binary.BigEndian.Uint16(msg[p+2:]))
			p += 4
			if len(msg) < p+n {
				break
			}
			if id == 0x002b && n == 2 {
				version = binary.BigEndian.Uint16(msg[p:])
			}
			p += n
		}
	}
	return version, suite, nil
}
