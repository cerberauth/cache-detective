package cacheability

import (
	"regexp"

	"github.com/cerberauth/harnessx"
)

// sensitiveDataPatterns are cheap, no-dependency heuristics for content that
// makes an authenticated-but-cacheable response (AuthDef) more than a
// theoretical misconfiguration: if a shared cache actually serves this body
// to another user, these are the kinds of values that leak. Not exhaustive —
// a false negative here just leaves the finding at its base severity, it
// never suppresses it.
var sensitiveDataPatterns = []struct {
	name    string
	pattern *regexp.Regexp
	// weak marks a pattern public content matches too, such as a contact
	// address or any long number.
	weak bool
}{
	{"email address", regexp.MustCompile(`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`), true},
	{"JWT", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`), false},
	{"credential/token field", regexp.MustCompile(`(?i)"(access_token|refresh_token|id_token|api_key|apikey|secret|password|ssn|credit_card|card_number|csrf_token|csrf|xsrf_token|session_id|session_token)"\s*:\s*"[^"]+"`), false},
	{"credit card number", regexp.MustCompile(`\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b`), true},
	{"SSN", regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), true},
}

// DetectSensitiveData scans a response body and Set-Cookie headers for
// content whose presence in a shared cache is a concrete rather than
// theoretical leak, per issue's escalation criteria: PII, tokens, or
// Set-Cookie. Returns the matched reasons (empty when nothing was found).
func DetectSensitiveData(body []byte, setCookie []string) []string {
	var reasons []string
	if len(setCookie) > 0 {
		reasons = append(reasons, "Set-Cookie header present")
	}
	for _, p := range sensitiveDataPatterns {
		if p.pattern.Match(body) {
			reasons = append(reasons, p.name+" found in response body")
		}
	}
	return reasons
}

// EvidenceConfidence is the confidence that content DetectSensitiveData matched
// is really sensitive: tentative when only patterns public content matches too
// did, and empty, keeping the check's default, otherwise.
func EvidenceConfidence(body []byte, setCookie []string) harnessx.Confidence {
	if len(setCookie) > 0 {
		return ""
	}
	weak := false
	for _, p := range sensitiveDataPatterns {
		if p.pattern.Match(body) {
			if !p.weak {
				return ""
			}
			weak = true
		}
	}
	if weak {
		return harnessx.ConfidenceTentative
	}
	return ""
}
