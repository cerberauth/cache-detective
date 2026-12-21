package cmd

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/cerberauth/x/telemetryx"
	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v4"
)

var (
	assertRules   string
	assertBaseURL string
	assertHeaders []string
	assertCookies []string
	assertBearer  string
	assertTimeout time.Duration
)

// assertRuleFile is the --rules file: header expectations for URLs, such as
// static assets being immutable or login pages being no-store.
type assertRuleFile struct {
	BaseURL string       `yaml:"base_url"`
	Rules   []assertRule `yaml:"rules"`
}

type assertRule struct {
	Name   string                   `yaml:"name"`
	URL    string                   `yaml:"url"`
	Status int                      `yaml:"status"`
	Expect map[string]headerMatcher `yaml:"expect"`
}

// headerMatcher is what a response header must satisfy. All the conditions it
// sets must hold; the header values are matched joined with ", ".
type headerMatcher struct {
	Equals   string   `yaml:"equals"`
	Contains []string `yaml:"contains"`
	Matches  string   `yaml:"matches"`
	Absent   bool     `yaml:"absent"`
}

type assertOutcome struct {
	Rule     string
	URL      string
	Failures []string
}

var assertCmd = &cobra.Command{
	Use:   "assert --rules <rules.yaml>",
	Short: "Check that responses carry the expected caching headers, to gate a CI build",
	Long: `Fetches the URLs of a rules file and checks their response headers, for example
that static assets are "immutable" and that login pages are "no-store". It
does not follow redirects, so a rule checks the response of its own URL.

The rules file:

  base_url: https://example.com        # optional, prefix for relative urls
  rules:
    - name: static assets are immutable
      url: /static/app.js
      status: 200                       # optional
      expect:
        Cache-Control:
          contains: [immutable, max-age=31536000]
    - name: login is never cached
      url: /login
      expect:
        Cache-Control: {contains: [no-store]}
        Set-Cookie: {absent: true}

A header expectation can set equals, contains (case-insensitive, all of them),
matches (a regular expression) and absent. The command exits 1 when a rule
fails or its URL cannot be fetched.

Use only against systems you own or have explicit written permission to test.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if assertRules == "" {
			return fmt.Errorf("--rules is required")
		}
		file, err := loadAssertRules(assertRules)
		if err != nil {
			return err
		}
		if assertBaseURL != "" {
			file.BaseURL = assertBaseURL
		}

		client := &http.Client{
			Timeout:       assertTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		extra := assertRequestHeaders(assertHeaders, assertCookies, assertBearer)

		failed := 0
		for _, rule := range file.Rules {
			out := runAssertRule(cmd.Context(), client, file.BaseURL, extra, rule)
			if len(out.Failures) == 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "PASS %s (%s)\n", out.Rule, out.URL)
				continue
			}
			failed++
			fmt.Fprintf(cmd.OutOrStdout(), "FAIL %s (%s)\n", out.Rule, out.URL)
			for _, f := range out.Failures {
				fmt.Fprintf(cmd.OutOrStdout(), "  - %s\n", f)
			}
		}

		fmt.Fprintf(cmd.OutOrStdout(), "\n%d of %d rules passed\n", len(file.Rules)-failed, len(file.Rules))
		if failed > 0 {
			telemetryx.Exit(cmd, 1)
		}
		return nil
	},
}

func init() {
	assertCmd.Flags().StringVar(&assertRules, "rules", "", "Path to the YAML rules file")
	assertCmd.Flags().StringVar(&assertBaseURL, "base-url", "", "Prefix for relative rule URLs, overriding base_url of the rules file")
	assertCmd.Flags().StringArrayVar(&assertHeaders, "header", nil, "Custom request header \"Name=Value\" (repeatable)")
	assertCmd.Flags().StringArrayVar(&assertCookies, "cookie", nil, "Cookie \"name=value\" to send with every request (repeatable)")
	assertCmd.Flags().StringVar(&assertBearer, "bearer", "", "Bearer token to send with every request")
	assertCmd.Flags().DurationVar(&assertTimeout, "timeout", 15*time.Second, "Per-request timeout")
}

// assertRequestHeaders builds the headers sent with every rule request. The
// cookies go in a single Cookie header, as a client must not send several.
func assertRequestHeaders(headers, cookies []string, bearer string) http.Header {
	extra := http.Header(parseHeaders(headers))
	pairs := make([]string, 0, len(cookies))
	for _, c := range parseCookies(cookies) {
		pairs = append(pairs, c.Name+"="+c.Value)
	}
	if len(pairs) > 0 {
		extra.Add("Cookie", strings.Join(pairs, "; "))
	}
	if bearer != "" {
		extra.Set("Authorization", "Bearer "+bearer)
	}
	return extra
}

func loadAssertRules(path string) (assertRuleFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return assertRuleFile{}, fmt.Errorf("assert: reading %s: %w", path, err)
	}
	var f assertRuleFile
	if err := yaml.Unmarshal(data, &f); err != nil {
		return assertRuleFile{}, fmt.Errorf("assert: parsing %s: %w", path, err)
	}
	if len(f.Rules) == 0 {
		return assertRuleFile{}, fmt.Errorf("assert: %s has no rules", path)
	}
	for i, r := range f.Rules {
		if r.URL == "" {
			return assertRuleFile{}, fmt.Errorf("assert: rule %d has no url", i+1)
		}
		for h, m := range r.Expect {
			if m.Matches != "" {
				if _, err := regexp.Compile(m.Matches); err != nil {
					return assertRuleFile{}, fmt.Errorf("assert: rule %d, header %s: invalid matches: %w", i+1, h, err)
				}
			}
		}
	}
	return f, nil
}

func runAssertRule(ctx context.Context, client *http.Client, baseURL string, extra http.Header, rule assertRule) assertOutcome {
	out := assertOutcome{Rule: rule.Name, URL: rule.URL}
	if out.Rule == "" {
		out.Rule = rule.URL
	}

	target, err := resolveRuleURL(baseURL, rule.URL)
	if err != nil {
		out.Failures = append(out.Failures, err.Error())
		return out
	}
	out.URL = target

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		out.Failures = append(out.Failures, err.Error())
		return out
	}
	for k, vs := range extra {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		out.Failures = append(out.Failures, fmt.Sprintf("request failed: %v", err))
		return out
	}
	defer resp.Body.Close()

	out.Failures = checkResponse(rule, resp.StatusCode, resp.Header)
	return out
}

func resolveRuleURL(baseURL, ref string) (string, error) {
	u, err := url.Parse(ref)
	if err != nil {
		return "", fmt.Errorf("invalid url %q: %w", ref, err)
	}
	if u.IsAbs() {
		return u.String(), nil
	}
	if baseURL == "" {
		return "", fmt.Errorf("url %q is relative and no base_url or --base-url is set", ref)
	}
	b, err := url.Parse(baseURL)
	if err != nil {
		return "", fmt.Errorf("invalid base url %q: %w", baseURL, err)
	}
	return b.ResolveReference(u).String(), nil
}

// checkResponse returns what a response does not satisfy of a rule.
func checkResponse(rule assertRule, status int, header http.Header) []string {
	var failures []string
	if rule.Status != 0 && status != rule.Status {
		failures = append(failures, fmt.Sprintf("status is %d, want %d", status, rule.Status))
	}
	for name, m := range rule.Expect {
		values := header.Values(name)
		if len(values) == 0 {
			if !m.Absent {
				failures = append(failures, fmt.Sprintf("%s is missing", name))
			}
			continue
		}
		value := strings.Join(values, ", ")
		if m.Absent {
			failures = append(failures, fmt.Sprintf("%s is %q, want it absent", name, value))
			continue
		}
		if m.Equals != "" && value != m.Equals {
			failures = append(failures, fmt.Sprintf("%s is %q, want %q", name, value, m.Equals))
		}
		for _, c := range m.Contains {
			if !strings.Contains(strings.ToLower(value), strings.ToLower(c)) {
				failures = append(failures, fmt.Sprintf("%s is %q, want it to contain %q", name, value, c))
			}
		}
		if m.Matches != "" && !regexp.MustCompile(m.Matches).MatchString(value) {
			failures = append(failures, fmt.Sprintf("%s is %q, want it to match %q", name, value, m.Matches))
		}
	}
	sort.Strings(failures)
	return failures
}
