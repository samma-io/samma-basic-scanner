// Package finding builds samma.io/scan/v2 messages, the same contract the
// Python detect scanners emit (samma-io/detect, common/samma_finding).
package finding

import (
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	Schema  = "samma.io/scan/v2"
	Scanner = "basic-scanner"

	Critical = "CRITICAL"
	High     = "HIGH"
	Medium   = "MEDIUM"
	Low      = "LOW"
	Info     = "INFO"

	Succeeded = "succeeded"
	Failed    = "failed"
	TimedOut  = "timed_out"

	evidenceMax = 1024
	messageMax  = 512
)

// Message is one JSON document: a finding or the closing run message.
type Message map[string]any

// Endpoint is what a finding is about. Port 0 means "the host".
type Endpoint struct {
	Port   int
	Scheme string
}

// Meta is the part of the envelope that is the same for every message of a run.
type Meta struct {
	Target, RunID, Version string
	// Legacy "samma-io" block, read by the bridge and the app.
	ScannerName, ID, JSON string
	Tags                  []string
}

// Check describes one finding type.
type Check struct {
	ID, Severity, Title, Remediation string
}

func (m Meta) envelope(kind string, at time.Time) Message {
	tags := m.Tags
	if tags == nil {
		tags = []string{}
	}
	return Message{
		"schema": Schema, "kind": kind, "scanner": Scanner,
		"scannerVersion": m.Version, "target": m.Target, "runId": m.RunID,
		"emittedAt": stamp(at),
		"samma-io":  map[string]any{"scanner": m.ScannerName, "id": m.ID, "tags": tags, "json": m.JSON},
	}
}

// Finding builds a finding. raw["host"], "port", "status" and "type" are also
// copied to the top level, where the bridge fills its table columns from.
func (m Meta) Finding(c Check, ep Endpoint, evidence string, raw map[string]any, at time.Time) Message {
	if raw == nil {
		raw = map[string]any{}
	}
	var port, scheme any
	if ep.Port > 0 {
		port = ep.Port
		raw["port"] = ep.Port
	}
	if ep.Scheme != "" {
		scheme = ep.Scheme
	}
	raw["host"] = m.Target
	raw["type"] = c.ID

	msg := m.envelope("finding", at)
	msg["checkId"] = c.ID
	msg["severity"] = c.Severity
	msg["title"] = c.Title
	msg["endpoint"] = map[string]any{"host": m.Target, "port": port, "scheme": scheme}
	msg["evidence"] = capText(evidence, evidenceMax)
	msg["remediation"] = c.Remediation
	msg["references"] = []string{}
	msg["cveIds"] = []string{}
	msg["compliance"] = []string{}
	msg["raw"] = raw
	for _, k := range []string{"host", "port", "type"} {
		if v, ok := raw[k]; ok {
			msg[k] = v
		}
	}
	return msg
}

// Run builds the single message that ends a scan.
func (m Meta) Run(outcome, reason string, started, finished time.Time, count int) Message {
	msg := m.envelope("run", finished)
	msg["outcome"] = outcome
	msg["message"] = capText(reason, messageMax)
	msg["startedAt"] = stamp(started)
	msg["finishedAt"] = stamp(finished)
	msg["findingCount"] = count
	msg["scan"] = "done"
	return msg
}

// Encode serialises a message; map keys come out sorted.
func Encode(msg Message) ([]byte, error) { return json.Marshal(msg) }

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func capText(s string, limit int) string {
	s = strings.Join(strings.Fields(strings.ToValidUTF8(s, "")), " ")
	if len(s) <= limit {
		return s
	}
	cut := limit - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
