// Package fingerprint tells what is running from what a target answered. The
// rules are YAML files embedded in the binary; each one carries fixtures that
// the tests run, so a rule cannot be added without showing what it matches.
package fingerprint

import (
	"embed"
	"fmt"
	"io/fs"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed rules/*.yaml
var embedded embed.FS

const (
	defaultWeight    = 100
	defaultThreshold = 100
	maxBody          = 256 << 10
	maxEvidence      = 120
)

// Subject is what the scanner saw. Fields it did not see stay empty.
type Subject struct {
	Header    http.Header
	Cookies   []string // names only
	Body      string
	Title     string
	Generator string
	Scripts   []string
	Favicon   string // sha256 of the favicon, hex
	NotFound  *Page  // the answer for a path that does not exist
}

// Page is one response.
type Page struct {
	Status int
	Header http.Header
	Body   string
}

// Match is one detected technology.
type Match struct {
	Name, Category, Version string
	// Confidence is the summed weight of the matchers that fired.
	Confidence int
	Evidence   []string
}

// Tech is the stable form used as a fact: name or name@version.
func (m Match) Tech() string {
	if m.Version == "" {
		return m.Name
	}
	return m.Name + "@" + m.Version
}

// Rule is one rule file entry.
type Rule struct {
	Name      string    `yaml:"name"`
	Category  string    `yaml:"category"`
	Threshold int       `yaml:"threshold"`
	Matchers  []Matcher `yaml:"matchers"`
	Tests     []Test    `yaml:"tests"`

	compiled []compiled
}

// Matcher looks at one part of the subject.
type Matcher struct {
	// In is header, cookie, body, title, generator, script, favicon,
	// notfound_header or notfound_body.
	In     string `yaml:"in"`
	Name   string `yaml:"name"` // the header name for header and notfound_header
	Regex  string `yaml:"regex"`
	Weight int    `yaml:"weight"`
}

type compiled struct {
	m  Matcher
	re *regexp.Regexp
}

// Test is a fixture: a subject and what this rule must make of it. An empty
// Expect means the rule must not match.
type Test struct {
	Headers   map[string]string `yaml:"headers"`
	Cookies   []string          `yaml:"cookies"`
	Body      string            `yaml:"body"`
	Title     string            `yaml:"title"`
	Generator string            `yaml:"generator"`
	Scripts   []string          `yaml:"scripts"`
	Favicon   string            `yaml:"favicon"`
	NotFound  *struct {
		Status  int               `yaml:"status"`
		Headers map[string]string `yaml:"headers"`
		Body    string            `yaml:"body"`
	} `yaml:"notfound"`
	Expect []string `yaml:"expect"`
}

func (t Test) subject() Subject {
	s := Subject{Header: toHeader(t.Headers), Cookies: t.Cookies, Body: t.Body, Title: t.Title,
		Generator: t.Generator, Scripts: t.Scripts, Favicon: t.Favicon}
	if t.NotFound != nil {
		s.NotFound = &Page{Status: t.NotFound.Status, Header: toHeader(t.NotFound.Headers), Body: t.NotFound.Body}
	}
	return s
}

func toHeader(in map[string]string) http.Header {
	h := http.Header{}
	for k, v := range in {
		h.Add(k, v)
	}
	return h
}

// Engine holds the compiled rules.
type Engine struct{ rules []*Rule }

var categories = []string{"webserver", "proxy", "cdn", "cms", "framework", "language", "library", "app", "device", "os"}

var inValues = []string{"header", "cookie", "body", "title", "generator", "script", "favicon", "notfound_header", "notfound_body"}

// Load reads the embedded rules.
func Load() (*Engine, error) {
	sub, err := fs.Sub(embedded, "rules")
	if err != nil {
		return nil, err
	}
	return LoadFS(sub)
}

// LoadFS reads every .yaml file of fsys and validates the rules.
func LoadFS(fsys fs.FS) (*Engine, error) {
	files, err := fs.Glob(fsys, "*.yaml")
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	e := &Engine{}
	seen := map[string]string{}
	for _, f := range files {
		data, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		dec := yaml.NewDecoder(strings.NewReader(string(data)))
		dec.KnownFields(true)
		var rules []*Rule
		if err := dec.Decode(&rules); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for _, r := range rules {
			if err := r.compile(); err != nil {
				return nil, fmt.Errorf("%s: rule %q: %w", f, r.Name, err)
			}
			if prev, dup := seen[r.Name]; dup {
				return nil, fmt.Errorf("%s: rule %q is also in %s", f, r.Name, prev)
			}
			seen[r.Name] = f
			e.rules = append(e.rules, r)
		}
	}
	return e, nil
}

func (r *Rule) compile() error {
	if r.Name == "" || strings.ContainsAny(r.Name, "@ \t") {
		return fmt.Errorf("name must be set and have no space or @")
	}
	if !slices.Contains(categories, r.Category) {
		return fmt.Errorf("category %q is not one of %v", r.Category, categories)
	}
	if r.Threshold == 0 {
		r.Threshold = defaultThreshold
	}
	if len(r.Matchers) == 0 {
		return fmt.Errorf("no matchers")
	}
	for i := range r.Matchers {
		m := &r.Matchers[i]
		if !slices.Contains(inValues, m.In) {
			return fmt.Errorf("matcher %d: in %q is not one of %v", i, m.In, inValues)
		}
		if (m.In == "header" || m.In == "notfound_header") && m.Name == "" {
			return fmt.Errorf("matcher %d: %s needs a name", i, m.In)
		}
		if m.Weight == 0 {
			m.Weight = defaultWeight
		}
		re, err := regexp.Compile("(?i)" + m.Regex)
		if err != nil {
			return fmt.Errorf("matcher %d: %w", i, err)
		}
		r.compiled = append(r.compiled, compiled{*m, re})
	}
	return nil
}

// Detect runs every rule and returns the matches sorted by technology.
func (e *Engine) Detect(s Subject) []Match {
	var out []Match
	for _, r := range e.rules {
		if m, ok := r.match(s); ok {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tech() < out[j].Tech() })
	return out
}

func (r *Rule) match(s Subject) (Match, bool) {
	m := Match{Name: r.Name, Category: r.Category}
	for _, c := range r.compiled {
		sub, evidence := c.find(s)
		if sub == nil {
			continue
		}
		m.Confidence += c.m.Weight
		m.Evidence = append(m.Evidence, evidence)
		if i := c.re.SubexpIndex("version"); i > 0 && m.Version == "" {
			m.Version = strings.TrimSpace(sub[i])
		}
	}
	return m, m.Confidence >= r.Threshold
}

// find returns the regexp submatches and a short description, or nil.
func (c compiled) find(s Subject) ([]string, string) {
	try := func(label, value string) ([]string, string) {
		if value == "" {
			return nil, ""
		}
		if sub := c.re.FindStringSubmatch(value); sub != nil {
			return sub, clip(label + ": " + sub[0])
		}
		return nil, ""
	}
	headerValue := func(h http.Header) string { return strings.Join(h.Values(c.m.Name), ", ") }
	switch c.m.In {
	case "header":
		return try("header "+strings.ToLower(c.m.Name), headerValue(s.Header))
	case "cookie":
		for _, name := range s.Cookies {
			if sub, ev := try("cookie", name); sub != nil {
				return sub, ev
			}
		}
	case "body":
		return try("body", clipBody(s.Body))
	case "title":
		return try("title", s.Title)
	case "generator":
		return try("generator", s.Generator)
	case "script":
		for _, u := range s.Scripts {
			if sub, ev := try("script", u); sub != nil {
				return sub, ev
			}
		}
	case "favicon":
		return try("favicon", s.Favicon)
	case "notfound_header":
		if s.NotFound != nil {
			return try("404 header "+strings.ToLower(c.m.Name), headerValue(s.NotFound.Header))
		}
	case "notfound_body":
		if s.NotFound != nil {
			return try("404 body", clipBody(s.NotFound.Body))
		}
	}
	return nil, ""
}

func clipBody(b string) string {
	if len(b) > maxBody {
		return b[:maxBody]
	}
	return b
}

func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxEvidence {
		return s[:maxEvidence-3] + "..."
	}
	return s
}

// SelfTest runs every rule's fixtures and returns what is wrong: a rule needs
// a fixture it matches and one it does not, and a rule with a version group
// needs a fixture that finds a version.
func (e *Engine) SelfTest() []error {
	var errs []error
	for _, r := range e.rules {
		positive, negative, versioned := false, false, false
		for i, t := range r.Tests {
			var got []string
			if m, ok := r.match(t.subject()); ok {
				got = []string{m.Tech()}
			}
			want := t.Expect
			if len(got) != len(want) || len(got) == 1 && got[0] != want[0] {
				errs = append(errs, fmt.Errorf("rule %s test %d: got %v, want %v", r.Name, i+1, got, want))
			}
			if len(want) == 0 {
				negative = true
			} else {
				positive = true
				versioned = versioned || strings.Contains(want[0], "@")
			}
		}
		if !positive || !negative {
			errs = append(errs, fmt.Errorf("rule %s needs a fixture it matches and one it does not", r.Name))
		}
		if r.hasVersion() && !versioned {
			errs = append(errs, fmt.Errorf("rule %s extracts a version but no fixture expects one", r.Name))
		}
	}
	return errs
}

func (r *Rule) hasVersion() bool {
	for _, c := range r.compiled {
		if c.re.SubexpIndex("version") > 0 {
			return true
		}
	}
	return false
}

// Names lists the rule names, for tests and tooling.
func (e *Engine) Names() []string {
	out := make([]string, len(e.rules))
	for i, r := range e.rules {
		out[i] = r.Name
	}
	return out
}
