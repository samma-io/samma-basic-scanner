package finding

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/nats-io/nats.go"
)

// Publisher is one place messages go.
type Publisher interface {
	Publish([]byte) error
	Close() error
}

type writer struct {
	w     io.Writer
	close func() error
}

func (p writer) Publish(b []byte) error {
	_, err := p.w.Write(append(b[:len(b):len(b)], '\n'))
	return err
}

func (p writer) Close() error {
	if p.close == nil {
		return nil
	}
	return p.close()
}

type natsPublisher struct {
	url, subject string
	opts         []nats.Option
	conn         *nats.Conn
}

func (p *natsPublisher) Publish(b []byte) error {
	if p.conn == nil {
		conn, err := nats.Connect(p.url, p.opts...)
		if err != nil {
			return fmt.Errorf("nats connect: %w", err)
		}
		p.conn = conn
	}
	if err := p.conn.Publish(p.subject, b); err != nil {
		return err
	}
	return p.conn.Flush()
}

func (p *natsPublisher) Close() error {
	if p.conn == nil {
		return nil
	}
	return p.conn.Drain()
}

// PublishersFromEnv follows the detect scanners: stdout always,
// <OUT_DIR>/basic-scanner.json when WRITE_TO_FILE is set and not "False",
// NATS when NATS_ENABLED is set and not "False".
func PublishersFromEnv(getenv func(string) string, stdout io.Writer) []Publisher {
	out := []Publisher{writer{w: stdout}}
	enabled := func(k string) bool { v := getenv(k); return v != "" && v != "False" }
	or := func(k, def string) string {
		if v := getenv(k); v != "" {
			return v
		}
		return def
	}
	if enabled("WRITE_TO_FILE") {
		path := filepath.Join(or("OUT_DIR", "/out"), Scanner+".json")
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			fmt.Fprintln(os.Stderr, "WARNING: not writing results to file:", err)
		} else {
			out = append(out, writer{w: f, close: f.Close})
		}
	}
	if enabled("NATS_ENABLED") {
		p := &natsPublisher{url: or("NATS_URL", "nats://localhost:4222"), subject: or("NATS_SUBJECT", "samma-io.scan")}
		if user := getenv("NATS_USER"); user != "" {
			p.opts = append(p.opts, nats.UserInfo(user, getenv("NATS_PASSWORD")))
		}
		out = append(out, p)
	}
	return out
}

// Emitter fans a message out to every publisher.
type Emitter struct{ Publishers []Publisher }

// Emit sends to all publishers; one broken sink does not stop the others.
func (e Emitter) Emit(msg Message) error {
	b, err := Encode(msg)
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range e.Publishers {
		errs = append(errs, p.Publish(b))
	}
	return errors.Join(errs...)
}

// Close closes all publishers.
func (e Emitter) Close() error {
	var errs []error
	for _, p := range e.Publishers {
		errs = append(errs, p.Close())
	}
	return errors.Join(errs...)
}
