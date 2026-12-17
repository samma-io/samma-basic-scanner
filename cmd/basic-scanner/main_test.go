package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/samma-io/samma-basic-scanner/internal/modules/ip"
	"github.com/samma-io/samma-basic-scanner/internal/scan"
)

type broken struct{}

func (broken) Name() string { return "broken" }
func (broken) Scan(context.Context, scan.Target) (scan.Result, error) {
	return scan.Result{Facts: scan.Facts{"x": {}}}, errors.New("boom")
}

func messages(t *testing.T, modules ...scan.Module) ([]map[string]any, int) {
	t.Helper()
	env := map[string]string{"TARGET": "192.0.2.10", "SAMMA_IO_ID": "t1", "SAMMA_IO_TAGS": "a, b", "OUT_DIR": t.TempDir()}
	var out bytes.Buffer
	code := run(context.Background(), func(k string) string { return env[k] }, &out, modules)
	var msgs []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatal(err)
		}
		msgs = append(msgs, m)
	}
	return msgs, code
}

func TestContract(t *testing.T) {
	msgs, code := messages(t, ip.Module{}, broken{})
	if code != 0 || len(msgs) != 2 {
		t.Fatalf("code %d, %d messages", code, len(msgs))
	}
	fact, end := msgs[0], msgs[1]
	for k, want := range map[string]any{
		"schema": "samma.io/scan/v2", "kind": "finding", "scanner": "basic-scanner",
		"target": "192.0.2.10", "checkId": "SAMMA-BASIC-FACT-IP", "severity": "INFO", "host": "192.0.2.10",
	} {
		if fact[k] != want {
			t.Errorf("%s = %v, want %v", k, fact[k], want)
		}
	}
	facts := fact["raw"].(map[string]any)["facts"].(map[string]any)
	if !reflect.DeepEqual(facts["ipv4_prefixes"], []any{"192.0.2.0/24"}) || !reflect.DeepEqual(facts["ipv6_prefixes"], []any{}) {
		t.Errorf("facts %v", facts)
	}
	if end["kind"] != "run" || end["outcome"] != "succeeded" || end["findingCount"] != 1.0 || end["message"] != "broken: boom" {
		t.Errorf("run %v", end)
	}
	if end["runId"] != fact["runId"] || end["samma-io"].(map[string]any)["id"] != "t1" {
		t.Errorf("run id or legacy block: %v", end)
	}
}

func TestAllModulesFailing(t *testing.T) {
	msgs, code := messages(t, broken{})
	if code != exitFailed || len(msgs) != 1 || msgs[0]["outcome"] != "failed" {
		t.Fatalf("code %d, %v", code, msgs)
	}
}
