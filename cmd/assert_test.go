package cmd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckResponse(t *testing.T) {
	h := http.Header{"Cache-Control": {"public, max-age=31536000, Immutable"}, "Set-Cookie": {"a=b"}}

	assert.Empty(t, checkResponse(assertRule{Status: 200, Expect: map[string]headerMatcher{
		"Cache-Control": {Contains: []string{"immutable", "max-age=31536000"}, Matches: `^public`},
	}}, 200, h))

	failures := checkResponse(assertRule{Status: 200, Expect: map[string]headerMatcher{
		"Cache-Control": {Contains: []string{"no-store"}},
		"Set-Cookie":    {Absent: true},
		"ETag":          {Contains: []string{"x"}},
		"Vary":          {Absent: true},
	}}, 302, h)
	assert.Len(t, failures, 4)
}

func TestCheckResponse_EqualsAndMatches(t *testing.T) {
	h := http.Header{"Cache-Control": {"no-store"}}
	assert.Empty(t, checkResponse(assertRule{Expect: map[string]headerMatcher{"Cache-Control": {Equals: "no-store"}}}, 200, h))
	assert.Len(t, checkResponse(assertRule{Expect: map[string]headerMatcher{"Cache-Control": {Equals: "private"}}}, 200, h), 1)
	assert.Len(t, checkResponse(assertRule{Expect: map[string]headerMatcher{"Cache-Control": {Matches: `^max-age`}}}, 200, h), 1)
}

func TestRunAssertRule(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/static/app.js":
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		case "/login":
			w.Header().Set("Cache-Control", "no-store")
		case "/redirect":
			http.Redirect(w, r, "/login", http.StatusFound)
		}
		if r.Header.Get("Authorization") == "Bearer tok" {
			w.Header().Set("X-Auth", "yes")
		}
	}))
	defer srv.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	out := runAssertRule(context.Background(), client, srv.URL, nil, assertRule{URL: "/static/app.js", Expect: map[string]headerMatcher{"Cache-Control": {Contains: []string{"immutable"}}}})
	assert.Empty(t, out.Failures)
	assert.Equal(t, srv.URL+"/static/app.js", out.URL)

	out = runAssertRule(context.Background(), client, srv.URL, nil, assertRule{URL: "/static/app.js", Expect: map[string]headerMatcher{"Cache-Control": {Contains: []string{"no-store"}}}})
	assert.Len(t, out.Failures, 1)

	out = runAssertRule(context.Background(), client, srv.URL, nil, assertRule{URL: "/redirect", Status: 302})
	assert.Empty(t, out.Failures, "redirects are not followed")

	out = runAssertRule(context.Background(), client, srv.URL, http.Header{"Authorization": {"Bearer tok"}}, assertRule{URL: "/login", Expect: map[string]headerMatcher{"X-Auth": {Equals: "yes"}}})
	assert.Empty(t, out.Failures)

	out = runAssertRule(context.Background(), client, "", nil, assertRule{URL: "/login"})
	assert.Len(t, out.Failures, 1, "relative url without a base")

	out = runAssertRule(context.Background(), &http.Client{Timeout: time.Second}, "", nil, assertRule{URL: "http://127.0.0.1:1/"})
	assert.Len(t, out.Failures, 1, "unreachable url fails the rule")
}

func TestAssertRequestHeaders(t *testing.T) {
	h := assertRequestHeaders([]string{"X-Env=ci"}, []string{"session=abc", "csrf=xyz"}, "tok")
	assert.Equal(t, []string{"session=abc; csrf=xyz"}, h.Values("Cookie"), "cookies share one header")
	assert.Equal(t, "Bearer tok", h.Get("Authorization"))
	assert.Equal(t, "ci", h.Get("X-Env"))

	assert.Empty(t, assertRequestHeaders(nil, nil, "").Values("Cookie"))
}

func TestLoadAssertRules(t *testing.T) {
	dir := t.TempDir()
	write := func(content string) string {
		p := filepath.Join(dir, "rules.yaml")
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
		return p
	}

	f, err := loadAssertRules(write(`
base_url: https://example.com
rules:
  - name: login
    url: /login
    expect:
      Cache-Control: {contains: [no-store]}
      Set-Cookie: {absent: true}
`))
	require.NoError(t, err)
	assert.Equal(t, "https://example.com", f.BaseURL)
	require.Len(t, f.Rules, 1)
	assert.Equal(t, []string{"no-store"}, f.Rules[0].Expect["Cache-Control"].Contains)
	assert.True(t, f.Rules[0].Expect["Set-Cookie"].Absent)

	_, err = loadAssertRules(write("rules: []"))
	assert.Error(t, err, "no rules")
	_, err = loadAssertRules(write("rules:\n  - name: x"))
	assert.Error(t, err, "no url")
	_, err = loadAssertRules(write("rules:\n  - url: /x\n    expect:\n      A: {matches: '('}"))
	assert.Error(t, err, "bad regexp")
	_, err = loadAssertRules(filepath.Join(dir, "missing.yaml"))
	assert.Error(t, err)
}
