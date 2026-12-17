package normalize

import (
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode"
)

var (
	tokenSplit = regexp.MustCompile(`[^.\-_~]+`)
	hexRun     = regexp.MustCompile(`^[0-9a-fA-F]{6,}$`)
	uuid       = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	nonce      = regexp.MustCompile(`'nonce-[^']*'`)
)

// random tells a generated token (hash, build id, session id) from a word or
// a version number.
func random(s string) bool {
	var digits, letters, mixes, cases int
	var prevDigit, prevUpper bool
	for i, r := range s {
		d, u := unicode.IsDigit(r), unicode.IsUpper(r)
		switch {
		case d:
			digits++
		case unicode.IsLetter(r):
			letters++
		}
		if i > 0 && d != prevDigit {
			mixes++
		}
		if i > 0 && !d && !prevDigit && u != prevUpper {
			cases++
		}
		prevDigit, prevUpper = d, u
	}
	switch {
	case digits >= 8 && letters == 0: // timestamps
		return true
	case hexRun.MatchString(s) && digits > 0 && letters > 0:
		return true
	case len(s) >= 8 && digits >= 2 && letters >= 2 && mixes >= 2:
		return true
	default: // QkXzJdLm
		return len(s) >= 8 && cases >= 4
	}
}

// Token replaces the generated parts of a name with "*".
func Token(s string) string {
	s = uuid.ReplaceAllString(s, "*")
	return tokenSplit.ReplaceAllStringFunc(s, func(t string) string {
		if random(t) {
			return "*"
		}
		return t
	})
}

// Path masks generated parts of a URL path. Bundler output (/_next/, /chunks/)
// is renamed and re-split on every build, so those file names are dropped.
func Path(p string) string {
	if p == "" {
		return "/"
	}
	parts := strings.Split(p, "/")
	for i := range parts {
		parts[i] = Token(parts[i])
	}
	last := len(parts) - 1
	if ext := path.Ext(parts[last]); ext != "" && (strings.Contains(p, "/_next/") || strings.Contains(p, "/chunks/")) {
		parts[last] = "*" + ext
	}
	return strings.Join(parts, "/")
}

// URL is scheme, host and masked path; query and fragment are dropped.
func URL(u *url.URL) string {
	return u.Scheme + "://" + strings.ToLower(u.Host) + Path(u.Path)
}

// Header folds whitespace and masks per-response nonces.
func Header(v string) string {
	return nonce.ReplaceAllString(strings.Join(strings.Fields(v), " "), "'nonce-*'")
}
