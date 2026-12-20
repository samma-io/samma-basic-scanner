package fingerprint

import (
	"net/http"
	"reflect"
	"testing"
	"testing/fstest"
)

func TestEmbeddedRulesPassTheirFixtures(t *testing.T) {
	e, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Names()) < 30 {
		t.Fatalf("only %d rules", len(e.Names()))
	}
	for _, err := range e.SelfTest() {
		t.Error(err)
	}
}

func TestDetectIsSortedAndStable(t *testing.T) {
	e, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	s := Subject{Header: http.Header{"Server": {"nginx/1.27.5"}, "X-Powered-By": {"PHP/8.2.1"}}}
	var first []string
	for range 3 {
		var techs []string
		for _, m := range e.Detect(s) {
			techs = append(techs, m.Tech())
		}
		if first == nil {
			first = techs
		}
		if !reflect.DeepEqual(techs, first) {
			t.Fatalf("not stable: %v vs %v", techs, first)
		}
	}
	if !reflect.DeepEqual(first, []string{"nginx@1.27.5", "php@8.2.1"}) {
		t.Fatalf("got %v", first)
	}
}

func TestBadRulesAreRefused(t *testing.T) {
	for name, y := range map[string]string{
		"bad regex":    "- {name: a, category: app, matchers: [{in: body, regex: '('}]}",
		"bad category": "- {name: a, category: nope, matchers: [{in: body, regex: x}]}",
		"bad in":       "- {name: a, category: app, matchers: [{in: cookiejar, regex: x}]}",
		"no name":      "- {name: a, category: app, matchers: [{in: header, regex: x}]}",
		"no matchers":  "- {name: a, category: app}",
		"unknown key":  "- {name: a, category: app, matchers: [{in: body, regex: x}], typo: 1}",
	} {
		if _, err := LoadFS(fstest.MapFS{"r.yaml": {Data: []byte(y)}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSelfTestCatchesAMissingFixture(t *testing.T) {
	y := "- {name: a, category: app, matchers: [{in: body, regex: x}], tests: [{body: x, expect: [a]}]}"
	e, err := LoadFS(fstest.MapFS{"r.yaml": {Data: []byte(y)}})
	if err != nil {
		t.Fatal(err)
	}
	if len(e.SelfTest()) == 0 {
		t.Fatal("a rule without a negative fixture passed")
	}
}

func TestThresholdNeedsSeveralMatchers(t *testing.T) {
	y := `- name: a
  category: app
  threshold: 100
  matchers:
    - {in: body, regex: 'alpha', weight: 60}
    - {in: title, regex: 'beta', weight: 60}
  tests:
    - {body: alpha, title: beta, expect: [a]}
    - {body: alpha, expect: []}
`
	e, err := LoadFS(fstest.MapFS{"r.yaml": {Data: []byte(y)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range e.SelfTest() {
		t.Error(err)
	}
}
