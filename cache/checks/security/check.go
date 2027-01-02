// Package security implements §5 of cache-detective: cache poisoning and
// cache deception probing. Every check here is opt-in — gated behind
// ProbeCtx.Aggressive — since a positive result means the check just
// demonstrated it can plant content in a shared cache other users may be
// served. Even with Aggressive set, ProbeCtx.MaxAggressiveRequests hard-caps
// how many extra requests any one check issues per resource.
package security

import (
	"context"
	_ "embed"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"

	"github.com/cerberauth/cache-detective/cache/cdn"
	"github.com/cerberauth/cache-detective/cache/checkbase"
	"github.com/cerberauth/cache-detective/cache/checks/cacheability"
	"github.com/cerberauth/cache-detective/findings"
)

const (
	// langParam is a common locale parameter name shared by the wordlists.
	langParam = "lang"

	// headerXForwardedHost is the most commonly honored host-override
	// header, referenced by name across several checks in this package
	// (response splitting, unkeyed-input mining, unkeyed-input exploitation
	// impact, URL-parser discrepancy poisoning) — kept as one constant rather than a repeated literal.
	headerXForwardedHost = "X-Forwarded-Host"

	// traversalFormPlain labels the unencoded "../" dot-segment spelling,
	// shared across the checks that try it alongside an encoded form.
	traversalFormPlain = "plain"
)

// aggressiveGate reports whether a security check should actually run. A
// check gated off returns gatedOff, a skipped result, so its findings are
// reported as not tested rather than tested clean.
func aggressiveGate(target harnessx.Target) bool {
	pctx, ok := target.Data.(*checkbase.ProbeCtx)
	return ok && pctx.Aggressive
}

func gatedOff() harnessx.Result {
	return harnessx.Result{Skipped: true, SkipReason: "requires --aggressive"}
}

// --- Unkeyed header injection (§5) -----------------------------------------

//go:embed unkeyed_header_injection/check.yaml
var unkeyedHeaderYAML []byte

var UnkeyedHeaderDef = findings.Catalog.MustParseCheckDefYAML("security", unkeyedHeaderYAML)

var UnkeyedHeaderCheck = checkdef.NewResourceCheck(UnkeyedHeaderDef, runUnkeyedHeader)

// unkeyedInputMarker is the value injected via each candidate; its
// unusual, invalid-looking form makes it safe to positively grep for in
// arbitrary response bodies/headers without colliding with real content.
const unkeyedInputMarker = "cache-detective-poison-marker.invalid"

// unkeyedAxis describes one input surface (header, cookie, query
// parameter) the unkeyed-input miner probes across its wordlist. Every
// axis shares the same Param Miner methodology: apply the candidate
// (carrying unkeyedInputMarker) to a cache-buster-isolated request, then
// check whether an unmodified follow-up request against that same
// isolated URL/header is served the marker back — proof the candidate
// reaches the origin and affects the response but isn't part of the cache
// key.
type unkeyedAxis struct {
	// Name identifies the input kind in finding titles/descriptions, e.g.
	// "header", "cookie", "query parameter".
	Name string
	// Wordlist is the axis's bundled default candidate names.
	Wordlist []string
	// Apply returns the poison request's URL and extra headers for
	// candidate given busterProbe, the cache-buster-isolated URL/header
	// the poison and confirm requests share.
	Apply func(candidate string, busterProbe checkbase.CacheBusterProbe) (string, http.Header)
}

func runUnkeyedHeader(ctx context.Context, target harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
	if !aggressiveGate(target) {
		return gatedOff(), nil
	}
	pctx := target.Data.(*checkbase.ProbeCtx)

	axes := []unkeyedAxis{
		{
			Name:     "header",
			Wordlist: defaultHeaderWordlist,
			Apply: func(candidate string, busterProbe checkbase.CacheBusterProbe) (string, http.Header) {
				return busterProbe.URL, checkbase.MergeHeader(busterProbe.Header, http.Header{candidate: {unkeyedInputMarker}})
			},
		},
		{
			Name:     "cookie",
			Wordlist: defaultCookieWordlist,
			Apply: func(candidate string, busterProbe checkbase.CacheBusterProbe) (string, http.Header) {
				cookieHeader := http.Header{"Cookie": {cookieHeaderValue(checkbase.EffectiveCookies(resource.URL, pctx), candidate, unkeyedInputMarker)}}
				return busterProbe.URL, checkbase.MergeHeader(busterProbe.Header, cookieHeader)
			},
		},
		{
			Name:     "query parameter",
			Wordlist: defaultParamWordlist,
			Apply: func(candidate string, busterProbe checkbase.CacheBusterProbe) (string, http.Header) {
				return withExtraQueryParam(busterProbe.URL, candidate, unkeyedInputMarker), busterProbe.Header
			},
		},
	}

	budget := pctx.MaxAggressiveRequests
	var obs []harnessx.Observation
	for _, axis := range axes {
		if budget < 2 {
			break
		}
		obs = append(obs, mineUnkeyedAxis(ctx, pctx, resource, &budget, axis, pctx.UnkeyedInputWordlist)...)
	}

	return harnessx.Result{Observations: obs}, nil
}

// mineUnkeyedAxis walks axis's bundled wordlist (plus any caller-supplied
// extraCandidates, deduplicated) applying its Param-Miner-style
// poison/confirm probe to each candidate until budget runs out.
func mineUnkeyedAxis(ctx context.Context, pctx *checkbase.ProbeCtx, resource harnessx.Resource, budget *int, axis unkeyedAxis, extraCandidates []string) []harnessx.Observation {
	var obs []harnessx.Observation
	for _, candidate := range dedupeCandidates(axis.Wordlist, extraCandidates) {
		if *budget < 2 {
			break
		}
		*budget -= 2

		// A fresh cache-buster token per candidate attempt: the poison and
		// confirm requests below share it, so they land on the same
		// isolated cache entry instead of the resource's real, canonical
		// one — see CacheBusterConfig.
		busterProbe, err := checkbase.NewCacheBusterProbe(resource.URL, pctx)
		if err != nil {
			continue
		}

		poisonURL, poisonHeader := axis.Apply(candidate, busterProbe)
		poisonReq, err := checkbase.NewRequest(ctx, poisonURL, pctx, poisonHeader)
		if err != nil {
			continue
		}
		poisoned, err := checkbase.Do(ctx, pctx, poisonReq)
		if err != nil {
			continue
		}
		if !strings.Contains(string(poisoned.Body), unkeyedInputMarker) && !containsHeaderValue(poisoned.Header, unkeyedInputMarker) {
			// The marker wasn't even reflected into this response — no
			// injection surface via this candidate, skip the confirmation
			// request.
			continue
		}

		confirmReq, err := checkbase.NewRequest(ctx, busterProbe.URL, pctx, busterProbe.Header)
		if err != nil {
			continue
		}
		confirm, err := checkbase.Do(ctx, pctx, confirmReq)
		if err != nil {
			continue
		}

		if strings.Contains(string(confirm.Body), unkeyedInputMarker) || containsHeaderValue(confirm.Header, unkeyedInputMarker) {
			confidence, ok := confirm.Confirm(ctx, "", func(again checkbase.Exchange) bool {
				return strings.Contains(string(again.Body), unkeyedInputMarker) || containsHeaderValue(again.Header, unkeyedInputMarker)
			})
			if !ok {
				continue
			}
			obs = append(obs, harnessx.Observation{
				Confidence:  confidence,
				Exchange:    confirm.Proof(),
				Baseline:    poisoned.Proof(),
				CheckID:     checkbase.CheckIDUnkeyedHeader,
				ResourceID:  resource.ID,
				Title:       fmt.Sprintf("Unkeyed %s injection via %s", axis.Name, candidate),
				Description: fmt.Sprintf("a marker injected via the %s %q was reflected into the response and then served, unmodified, to a follow-up plain request — %s is not part of the cache key", axis.Name, candidate, candidate),
				Evidence:    fmt.Sprintf("injected %s %s: %s", axis.Name, candidate, unkeyedInputMarker),
				Metadata:    map[string]string{checkbase.SeverityKey: checkbase.SeverityCritical},
			})
		}
	}

	return obs
}

// dedupeCandidates merges wordlist and extra, preserving order and
// dropping repeats — extra (a user-supplied custom wordlist) is applied
// to every axis, so it commonly repeats an axis's own bundled entries.
func dedupeCandidates(wordlist, extra []string) []string {
	out := make([]string, 0, len(wordlist)+len(extra))
	seen := make(map[string]bool, len(wordlist)+len(extra))
	for _, c := range wordlist {
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	for _, c := range extra {
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return out
}

// cookieHeaderValue builds a Cookie request-header value carrying every
// one of existing's cookies plus name=value, so a cookie-candidate probe
// doesn't drop the caller's configured session/auth cookies.
func cookieHeaderValue(existing []checkbase.Cookie, name, value string) string {
	parts := make([]string, 0, len(existing)+1)
	for _, c := range existing {
		parts = append(parts, c.Name+"="+c.Value)
	}
	parts = append(parts, name+"="+value)
	return strings.Join(parts, "; ")
}

// withExtraQueryParam returns rawURL with key=value set on its query
// string, preserving every existing query parameter (including a
// cache-buster token already applied by NewCacheBusterProbe).
func withExtraQueryParam(rawURL, key, value string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// joinReasons renders DetectSensitiveData's matched reasons into a single
// evidence/description fragment. A local copy of cacheability's own
// unexported helper of the same name/shape, kept here rather than exported
// across package boundaries for one call site.
func joinReasons(reasons []string) string {
	return strings.Join(reasons, ", ")
}

func containsHeaderValue(h http.Header, marker string) bool {
	for _, vs := range h {
		for _, v := range vs {
			if strings.Contains(v, marker) {
				return true
			}
		}
	}
	return false
}

// --- Cache deception (§5) --------------------------------------------------

//go:embed cache_deception/check.yaml
var cacheDeceptionYAML []byte

var CacheDeceptionDef = findings.Catalog.MustParseCheckDefYAML("security", cacheDeceptionYAML)

var CacheDeceptionCheck = checkdef.NewResourceCheck(CacheDeceptionDef, runCacheDeception)

// deceptionDelimiters are characters research (PortSwigger's "Gotta cache
// 'em all", 2024; the earlier "Cached and Confused" paper) has found
// shared caches use to mark the end of the "meaningful" path — deciding
// cacheability from whatever static-looking suffix follows — while the
// origin keeps routing on the full, undelimited path. Tried ahead of the
// plain-suffix sweep below since they're cheap (few combinations) and
// probe a distinct mechanism from a bare static extension.
var deceptionDelimiters = []string{";", "%00", "%0a", "$"}

// deceptionSuffixes are path-confusion suffixes known to be cached by
// default on many CDN configs: delimiter+static-extension combinations
// (see deceptionDelimiters), a nonexistent path segment appended after the
// real one, plus every static-asset extension any CDN in the registry
// (cache/cdn) caches by default — see Signature.StaticExtensions — both as
// a bare suffix (".js") and as a nonexistent sub-path ("/nonexistent.js").
var deceptionSuffixes = buildDeceptionSuffixes()

func buildDeceptionSuffixes() []string {
	exts := cdn.AllStaticExtensions()
	suffixes := make([]string, 0, len(deceptionDelimiters)*2+len(exts)*2)
	for _, d := range deceptionDelimiters {
		suffixes = append(suffixes, d+".css", d+".js")
	}
	for _, ext := range exts {
		suffixes = append(suffixes, ext, "/nonexistent"+ext)
	}
	return suffixes
}

func runCacheDeception(ctx context.Context, target harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
	if !aggressiveGate(target) {
		return gatedOff(), nil
	}
	pctx := target.Data.(*checkbase.ProbeCtx)

	baseReq, err := checkbase.NewRequest(ctx, resource.URL, pctx, nil)
	if err != nil {
		return harnessx.Result{}, err
	}
	base, err := checkbase.Do(ctx, pctx, baseReq)
	if err != nil {
		return harnessx.Result{}, err
	}

	budget := pctx.MaxAggressiveRequests
	var obs []harnessx.Observation
	for _, suffix := range deceptionSuffixes {
		if budget <= 0 {
			break
		}
		budget--

		deceptiveURL := appendPathSuffix(resource.URL, suffix)
		req, err := checkbase.NewRequest(ctx, deceptiveURL, pctx, nil)
		if err != nil {
			continue
		}
		ex, err := checkbase.Do(ctx, pctx, req)
		if err != nil {
			continue
		}

		if sameResponse(base, ex) && cacheableResponse(ex.Method, ex.StatusCode, ex.Header) {
			// A generic/public response still matching after the suffix just
			// shows the origin ignores it — not a vulnerability on its own.
			// This is "cache stores private content", distinct from
			// poisoning, so only report it once the content it would store
			// is actually private: the request carried credentials, or the
			// body/Set-Cookie itself carries PII/token/session material.
			reasons := cacheability.DetectSensitiveData(base.Body, base.Header.Values("Set-Cookie"))
			authenticated := checkbase.IsAuthenticated(resource.URL, pctx)
			if !authenticated && len(reasons) == 0 {
				continue
			}

			severity := checkbase.SeverityMedium
			sensitivity := "the request carried credentials (bearer token or cookie), so the stored response is tied to that session even without an obvious PII/token marker in the body"
			if len(reasons) > 0 {
				severity = checkbase.SeverityHigh
				sensitivity = "the response carries " + joinReasons(reasons)
			}
			if authenticated && len(reasons) > 0 {
				severity = checkbase.SeverityCritical
			}

			confidence, ok := ex.Confirm(ctx, deceptionConfidence(authenticated, base), func(again checkbase.Exchange) bool {
				return sameResponse(base, again) && cacheableResponse(again.Method, again.StatusCode, again.Header)
			})
			if !ok {
				continue
			}
			obs = append(obs, harnessx.Observation{
				Confidence: confidence,
				// what was cached holds the data of the user
				Exchange:      ex.Withheld(),
				Baseline:      base.Withheld(),
				CheckID:       checkbase.CheckIDCacheDeception,
				ResourceID:    resource.ID,
				Title:         "Cache deception via path confusion",
				Description:   fmt.Sprintf("appending %q to the resource path still served the original (identical) response body, and that response looks cacheable — a static-extension/path-confusion cache-deception surface: %s, not a generic page anyone could already reach", suffix, sensitivity),
				Evidence:      "probed: " + deceptiveURL,
				Metadata:      map[string]string{checkbase.SeverityKey: severity},
				Informational: severity == checkbase.SeverityInfo,
			})
		}
	}

	return harnessx.Result{Observations: obs}, nil
}

// deceptionConfidence lowers a deception observation on an anonymous request
// whose sensitive content is only weak evidence.
func deceptionConfidence(authenticated bool, base checkbase.Exchange) harnessx.Confidence {
	if authenticated {
		return ""
	}
	return cacheability.EvidenceConfidence(base.Body, base.Header.Values("Set-Cookie"))
}

// cacheableResponse defers to the same RFC 9111 analysis the cacheability
// check (§1) uses, rather than a header-substring heuristic: a response with
// no Cache-Control at all is still cacheable by default status/method
// semantics (e.g. a bare 200 GET), which is exactly the case a static-file
// path-confusion deception exploits — the deceptive path never sets its own
// Cache-Control, it just rides the origin's default cacheability.
// appendPathSuffix appends suffix to resourceURL's path, leaving any
// existing query string untouched — rather than blindly concatenating onto
// the end of the whole URL, which would land a suffix like ";.css" or
// "%00.css" inside an existing query value instead of the path, corrupting
// it (and, for a literal "%00", turning a path-confusion probe into an
// unrelated live meta-character injection against the origin's query
// handling). suffix is inserted as raw text, not re-escaped, so delimiter
// suffixes carrying a literal "%00"/"%0a" reach the wire as those three/four
// characters, not a decoded byte — matching how a real client sends them.
func appendPathSuffix(resourceURL, suffix string) string {
	base, query, hasQuery := strings.Cut(resourceURL, "?")
	base = strings.TrimRight(base, "/") + suffix
	if hasQuery {
		return base + "?" + query
	}
	return base
}

func cacheableResponse(method string, statusCode int, h http.Header) bool {
	return cacheability.Analyze(method, statusCode, h, false).Cacheable
}

// --- Error-response caching (§5) -------------------------------------------

//go:embed error_caching/check.yaml
var errorCachingYAML []byte

var ErrorCachingDef = findings.Catalog.MustParseCheckDefYAML("security", errorCachingYAML)

var ErrorCachingCheck = checkdef.NewResourceCheck(ErrorCachingDef, runErrorCaching)

func runErrorCaching(ctx context.Context, target harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
	if !aggressiveGate(target) {
		return gatedOff(), nil
	}
	pctx := target.Data.(*checkbase.ProbeCtx)

	// The probe itself provokes the error, so it's built against a
	// cache-buster-isolated URL: if the origin's error response turns out
	// to be cacheable, it's the buster's cache entry that carries it, not
	// the resource's real, canonical one.
	busterProbe, err := checkbase.NewCacheBusterProbe(resource.URL, pctx)
	if err != nil {
		return harnessx.Result{}, err
	}
	req, err := checkbase.NewRequest(ctx, busterProbe.URL, pctx, checkbase.MergeHeader(busterProbe.Header, http.Header{"Range": {"bytes=999999999-"}}))
	if err != nil {
		return harnessx.Result{}, err
	}
	ex, err := checkbase.Do(ctx, pctx, req)
	if err != nil {
		return harnessx.Result{}, err
	}

	if ex.StatusCode < 400 {
		return harnessx.Result{}, nil
	}

	cc := strings.ToLower(ex.Header.Get("Cache-Control"))
	if strings.Contains(cc, "no-store") || strings.Contains(cc, "no-cache") {
		return harnessx.Result{}, nil
	}
	if !strings.Contains(cc, "max-age") && ex.Header.Get("Expires") == "" {
		return harnessx.Result{}, nil
	}

	return harnessx.Result{Observations: []harnessx.Observation{{
		Exchange:    ex.Proof(),
		CheckID:     checkbase.CheckIDErrorCaching,
		ResourceID:  resource.ID,
		Title:       "Error response is cacheable",
		Description: fmt.Sprintf("a %d error response carries cache-control directives that make it cacheable — a transient error could be served to other users for the declared TTL", ex.StatusCode),
		Evidence:    fmt.Sprintf("status=%d cache-control=%q", ex.StatusCode, ex.Header.Get("Cache-Control")),
		Metadata:    map[string]string{checkbase.SeverityKey: checkbase.SeverityMedium},
	}}}, nil
}

// --- Response splitting via cache-key manipulation (§5) --------------------

//go:embed response_splitting/check.yaml
var responseSplittingYAML []byte

var ResponseSplittingDef = findings.Catalog.MustParseCheckDefYAML("security", responseSplittingYAML)

var ResponseSplittingCheck = checkdef.NewResourceCheck(ResponseSplittingDef, runResponseSplitting)

func runResponseSplitting(ctx context.Context, target harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
	if !aggressiveGate(target) {
		return gatedOff(), nil
	}
	pctx := target.Data.(*checkbase.ProbeCtx)
	const injectedHeaderName = "X-Cache-Detective-Injected"
	// Go's net/http rejects raw CR/LF in header values before they ever hit
	// the wire (net/http.Header.Write / textproto validate this), so the
	// payload is sent URL-encoded — the way it would reach a vulnerable
	// origin that itself decodes and reflects the value into a raw header
	// write. A defended origin either rejects/sanitizes it or reflects it
	// verbatim (still encoded); only a real split shows up as a second,
	// literal header in the parsed response, which is what's checked for.
	payload := "x%0d%0a" + injectedHeaderName + ":%20injected"

	// Cache-buster-isolated, same as the other §5 checks: this probe writes
	// an attacker-controlled header into whatever cache entry it lands on.
	busterProbe, err := checkbase.NewCacheBusterProbe(resource.URL, pctx)
	if err != nil {
		return harnessx.Result{}, err
	}
	req, err := checkbase.NewRequest(ctx, busterProbe.URL+withMarkerQuery(busterProbe.URL, payload), pctx, checkbase.MergeHeader(busterProbe.Header, http.Header{
		headerXForwardedHost: {payload},
	}))
	if err != nil {
		return harnessx.Result{}, err
	}
	ex, err := checkbase.Do(ctx, pctx, req)
	if err != nil {
		return harnessx.Result{}, err
	}

	if ex.Header.Get(injectedHeaderName) != "" {
		return harnessx.Result{Observations: []harnessx.Observation{{
			Exchange:    ex.Proof(),
			CheckID:     checkbase.CheckIDResponseSplitting,
			ResourceID:  resource.ID,
			Title:       "Response splitting via unkeyed input",
			Description: "a CRLF-encoded payload placed in an unkeyed header was reflected as a literal, separate response header — if this response is cacheable, an attacker-controlled header can be planted into the shared cache",
			Evidence:    "injected header observed: " + injectedHeaderName,
			Metadata:    map[string]string{checkbase.SeverityKey: checkbase.SeverityCritical},
		}}}, nil
	}
	return harnessx.Result{}, nil
}

func withMarkerQuery(resourceURL, payload string) string {
	sep := "?"
	if strings.Contains(resourceURL, "?") {
		sep = "&"
	}
	return sep + "cd_probe=" + payload
}

// --- Cache-Poisoned Denial of Service / CPDoS (§5) --------------------------

//go:embed cpdos/check.yaml
var cPDoSYAML []byte

var CPDoSDef = findings.Catalog.MustParseCheckDefYAML("security", cPDoSYAML)

var CPDoSCheck = checkdef.NewResourceCheck(CPDoSDef, runCPDoS)

// cpdosHeaderPadding is sized to sit between a typical origin's own header
// block limit (e.g. Apache/nginx's ~8KB default) and a typical CDN's more
// generous one (e.g. CloudFront's 20KB) — large enough to trip an origin
// limit while still being small enough that most fronting caches forward
// it untouched.
var cpdosHeaderPadding = strings.Repeat("A", 12000)

// cpdosMetaCharacters are control characters a CDN commonly forwards
// after percent-decoding a query value, but that stricter origin input
// validation rejects outright.
var cpdosMetaCharacters = []string{"\x00", "\r", "\n"}

func runCPDoS(ctx context.Context, target harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
	if !aggressiveGate(target) {
		return gatedOff(), nil
	}
	pctx := target.Data.(*checkbase.ProbeCtx)
	budget := pctx.MaxAggressiveRequests

	var obs []harnessx.Observation
	// minCost is the fewest requests a variant needs to reach a verdict, so a
	// nearly-exhausted budget skips it instead of starting a probe it can't
	// finish. Each probe deducts what it actually spends from budget: HHO
	// poisons, confirms and re-checks after cpdosTTLWindow (3); HMO poisons
	// and confirms once (2); HMC does poison + confirm + re-check per
	// meta-character it tries (3 each).
	probes := []struct {
		fn      func(context.Context, *checkbase.ProbeCtx, harnessx.Resource, *int) (harnessx.Observation, bool)
		minCost int
	}{
		{probeCPDoSHeaderOversize, 3},
		{probeCPDoSMethodOverride, 2},
		{probeCPDoSMetaCharacter, 3},
	}
	for _, probe := range probes {
		if budget < probe.minCost {
			break
		}
		ob, found := probe.fn(ctx, pctx, resource, &budget)
		if !found {
			continue
		}
		obs = append(obs, ob)
		// A confirmed poisoning leaves the (typically single-slot, in these
		// simulated caches) resource stuck serving the error it just
		// planted — running the remaining variants against it now would
		// just observe that same residual poisoning and misattribute it to
		// a mechanism that didn't actually cause it. One confirmed finding
		// per resource is enough to flag it as CPDoS-vulnerable.
		break
	}

	return harnessx.Result{Observations: obs}, nil
}

// cpdosConfirm reissues a plain request against bustedURL (and its buster
// header, if any) after a poisoning probe and reports whether the same
// error status came back — i.e. whether the provoked error was cached and
// is now being replayed to ordinary callers, rather than being a one-off
// response to the probe itself. bustedURL/busterHeader must be the exact
// CacheBusterProbe the poisoning request used, so the confirm request lands
// on the same isolated cache entry instead of the resource's real,
// canonical one.
func cpdosConfirm(ctx context.Context, pctx *checkbase.ProbeCtx, bustedURL string, busterHeader http.Header, poisonedStatus int) (checkbase.Exchange, bool) {
	confirmReq, err := checkbase.NewRequest(ctx, bustedURL, pctx, busterHeader)
	if err != nil {
		return checkbase.Exchange{}, false
	}
	confirm, err := checkbase.Do(ctx, pctx, confirmReq)
	if err != nil {
		return checkbase.Exchange{}, false
	}
	return confirm, confirm.StatusCode == poisonedStatus
}

// cpdosTTLWindow is how long cpdosConfirmPersists waits between its
// immediate confirm and its delayed re-check. CPDoS's actual impact is a
// shared cache replaying a planted error to *other* callers for however
// long that entry lives; an error gone again within a couple of seconds
// never has a realistic chance to reach anyone but the probe itself, so
// it's not worth reporting as impact. A var, not a const, so tests can
// shrink it instead of spending real wall-clock time on every run.
var cpdosTTLWindow = 2 * time.Second

// cpdosConfirmPersists is cpdosConfirm plus a delayed second check: it
// reports true only when the poisoned error is still being served after
// cpdosTTLWindow has elapsed, not just on an immediate follow-up request —
// so a trivially short-lived cache entry isn't mistaken for a real finding.
func cpdosConfirmPersists(ctx context.Context, pctx *checkbase.ProbeCtx, bustedURL string, busterHeader http.Header, poisonedStatus int) (checkbase.Exchange, bool) {
	if _, ok := cpdosConfirm(ctx, pctx, bustedURL, busterHeader, poisonedStatus); !ok {
		return checkbase.Exchange{}, false
	}
	select {
	case <-ctx.Done():
		return checkbase.Exchange{}, false
	case <-time.After(cpdosTTLWindow):
	}
	return cpdosConfirm(ctx, pctx, bustedURL, busterHeader, poisonedStatus)
}

// probeCPDoSHeaderOversize implements CPDoS's "HTTP Header Oversize" (HHO)
// variant: a header block a fronting cache accepts but the origin doesn't.
func probeCPDoSHeaderOversize(ctx context.Context, pctx *checkbase.ProbeCtx, resource harnessx.Resource, budget *int) (harnessx.Observation, bool) {
	*budget -= 3
	busterProbe, err := checkbase.NewCacheBusterProbe(resource.URL, pctx)
	if err != nil {
		return harnessx.Observation{}, false
	}
	poisonReq, err := checkbase.NewRequest(ctx, busterProbe.URL, pctx, checkbase.MergeHeader(busterProbe.Header, http.Header{"X-Cache-Detective-Padding": {cpdosHeaderPadding}}))
	if err != nil {
		return harnessx.Observation{}, false
	}
	poisoned, err := checkbase.Do(ctx, pctx, poisonReq)
	if err != nil || poisoned.StatusCode < 400 {
		return harnessx.Observation{}, false
	}

	confirm, ok := cpdosConfirmPersists(ctx, pctx, busterProbe.URL, busterProbe.Header, poisoned.StatusCode)
	if !ok {
		return harnessx.Observation{}, false
	}
	return harnessx.Observation{
		Exchange:    confirm.Proof(),
		Baseline:    poisoned.Proof(),
		CheckID:     checkbase.CheckIDCPDoS,
		ResourceID:  resource.ID,
		Title:       "CPDoS via oversized headers (HHO)",
		Description: fmt.Sprintf("an oversized header block (sized between a typical origin's own header-block limit and a typical CDN's more generous one) provoked a %d origin error, and the same error was still being served %s later to a follow-up plain request without that header — a shared cache accepting a larger header block than the origin is caching and replaying that error to every caller for longer than a trivial window", poisoned.StatusCode, cpdosTTLWindow),
		Evidence:    fmt.Sprintf("status=%d after an oversized header, confirmed again %s later on an unmodified follow-up request", poisoned.StatusCode, cpdosTTLWindow),
		Metadata:    map[string]string{checkbase.SeverityKey: checkbase.SeverityHigh},
	}, true
}

// cpdosOverrideHeaders are the method-override header names different
// frameworks/origins honor — Rails/Sinatra-style "X-HTTP-Method-Override",
// the older "X-Method-Override" some Java/Ruby stacks accept, and
// "X-HTTP-Method" used by a handful of others — tried in turn since which
// one (if any) an origin actually honors isn't knowable up front.
var cpdosOverrideHeaders = []string{"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method"}

// cpdosOverrideMethods are the methods tried via each override header: all
// three are typically blocked/unimplemented on a read-only GET endpoint,
// making an origin error (and the cache poisoned from it) likely.
var cpdosOverrideMethods = []string{"DELETE", "PUT", "PATCH"}

// cpdosRFC9110CacheableStatuses are the error statuses RFC 9110 §15.1
// actually gives default cache semantics to (404, 405, 410, 501 — mirroring
// cacheability.StatusDefaultCacheable's error-status subset). A cache
// storing one of these is conforming, if still risky when a method-override
// header is what produced it.
var cpdosRFC9110CacheableStatuses = map[int]bool{404: true, 405: true, 410: true, 501: true}

// cpdosOverCachedStatuses are statuses RFC 9110 gives *no* default cache
// semantics to, that real-world CDNs have nonetheless been observed to
// cache (the original CPDoS disclosure's examples): a cache storing one of
// these isn't just replaying an HMO-induced error, it's doing so for a
// status it was never supposed to treat as cacheable at all.
var cpdosOverCachedStatuses = map[int]bool{400: true, 403: true, 500: true}

// probeCPDoSMethodOverride implements CPDoS's "HTTP Method Override" (HMO)
// variant: a header letting the origin re-interpret a GET as another
// method, invisibly to the cache which keys purely on the real method/line.
// Tries every header/method combination in cpdosOverrideHeaders ×
// cpdosOverrideMethods in turn until budget runs out or one is confirmed
// poisoned.
func probeCPDoSMethodOverride(ctx context.Context, pctx *checkbase.ProbeCtx, resource harnessx.Resource, budget *int) (harnessx.Observation, bool) {
	for _, header := range cpdosOverrideHeaders {
		for _, method := range cpdosOverrideMethods {
			if *budget < 2 {
				return harnessx.Observation{}, false
			}
			*budget -= 2

			busterProbe, err := checkbase.NewCacheBusterProbe(resource.URL, pctx)
			if err != nil {
				continue
			}
			poisonReq, err := checkbase.NewRequest(ctx, busterProbe.URL, pctx, checkbase.MergeHeader(busterProbe.Header, http.Header{header: {method}}))
			if err != nil {
				continue
			}
			poisoned, err := checkbase.Do(ctx, pctx, poisonReq)
			if err != nil || poisoned.StatusCode < 400 {
				continue
			}

			confirm, ok := cpdosConfirm(ctx, pctx, busterProbe.URL, busterProbe.Header, poisoned.StatusCode)
			if !ok {
				continue
			}

			severity := checkbase.SeverityHigh
			classification := fmt.Sprintf("RFC 9110 §15.1 gives status %d default cache semantics on its own, so a conforming cache storing it is expected behavior — the risk here is specifically that a method-override header, not the real GET, is what produced it", poisoned.StatusCode)
			if cpdosOverCachedStatuses[poisoned.StatusCode] {
				severity = checkbase.SeverityCritical
				classification = fmt.Sprintf("RFC 9110 §15.1 gives status %d no default cache semantics at all, yet the cache stored and replayed it anyway — a CDN known to over-cache statuses it was never supposed to treat as cacheable", poisoned.StatusCode)
			} else if !cpdosRFC9110CacheableStatuses[poisoned.StatusCode] {
				classification = fmt.Sprintf("status %d isn't one of RFC 9110 §15.1's cacheable-by-default error statuses (404/405/410/501) or a status CDNs are commonly known to over-cache (400/403/500); the cache stored it regardless", poisoned.StatusCode)
			}

			return harnessx.Observation{
				Exchange:      confirm.Proof(),
				Baseline:      poisoned.Proof(),
				CheckID:       checkbase.CheckIDCPDoS,
				ResourceID:    resource.ID,
				Title:         "CPDoS via method override (HMO)",
				Description:   fmt.Sprintf("a GET carrying %s: %s honored by the origin provoked a %d error, and a follow-up plain GET received the same error — the cache keyed on the real GET method/line, unaware the override header changed how the origin handled it. %s", header, method, poisoned.StatusCode, classification),
				Evidence:      fmt.Sprintf("status=%d after %s: %s, then again on an unmodified follow-up GET", poisoned.StatusCode, header, method),
				Metadata:      map[string]string{checkbase.SeverityKey: severity},
				Informational: severity == checkbase.SeverityInfo,
			}, true
		}
	}
	return harnessx.Observation{}, false
}

// cpdosMetaCharacterNames labels cpdosMetaCharacters for findings/evidence,
// in the same order, so a report reads "NUL"/"CR"/"LF" instead of an
// unprintable byte.
var cpdosMetaCharacterNames = []string{"NUL (\\x00)", "CR (\\r)", "LF (\\n)"}

// probeCPDoSMetaCharacter implements CPDoS's "HTTP Meta Character" (HMC)
// variant: a control character in an existing query value the origin
// rejects, while the cache keys on the path alone. Needs an existing query
// parameter to mutate — a resource with no query string has no surface for
// this variant, and is silently skipped. Tries every character in
// cpdosMetaCharacters in turn (not just the first) until budget runs out or
// one provokes a poisoned error that's still being served cpdosTTLWindow
// later — a trivially short-lived entry never reaches anyone but the probe.
func probeCPDoSMetaCharacter(ctx context.Context, pctx *checkbase.ProbeCtx, resource harnessx.Resource, budget *int) (harnessx.Observation, bool) {
	u, err := url.Parse(resource.URL)
	if err != nil || u.RawQuery == "" {
		return harnessx.Observation{}, false
	}
	q := u.Query()
	var param string
	for k := range q {
		param = k
		break
	}
	if param == "" {
		return harnessx.Observation{}, false
	}

	for i, ch := range cpdosMetaCharacters {
		if *budget < 1 {
			return harnessx.Observation{}, false
		}
		*budget--

		// The buster probe wraps the plain resource URL, so the confirm
		// request below (busterProbe.URL) carries no meta-character: it must
		// observe whether the cache replays the error to an ordinary caller,
		// not re-send the malicious query and trivially get the error again.
		busterProbe, err := checkbase.NewCacheBusterProbe(resource.URL, pctx)
		if err != nil {
			continue
		}
		poisonedURL, err := url.Parse(busterProbe.URL)
		if err != nil {
			continue
		}
		pq := poisonedURL.Query()
		pq.Set(param, pq.Get(param)+ch)
		poisonedURL.RawQuery = pq.Encode()

		poisonReq, err := checkbase.NewRequest(ctx, poisonedURL.String(), pctx, busterProbe.Header)
		if err != nil {
			continue
		}
		poisoned, err := checkbase.Do(ctx, pctx, poisonReq)
		if err != nil || poisoned.StatusCode < 400 {
			continue
		}

		if *budget < 2 {
			return harnessx.Observation{}, false
		}
		*budget -= 2
		confirm, ok := cpdosConfirmPersists(ctx, pctx, busterProbe.URL, busterProbe.Header, poisoned.StatusCode)
		if !ok {
			continue
		}

		name := ch
		if i < len(cpdosMetaCharacterNames) {
			name = cpdosMetaCharacterNames[i]
		}
		return harnessx.Observation{
			Exchange:    confirm.Proof(),
			Baseline:    poisoned.Proof(),
			CheckID:     checkbase.CheckIDCPDoS,
			ResourceID:  resource.ID,
			Title:       "CPDoS via HTTP meta-character (HMC)",
			Description: fmt.Sprintf("a %s meta-character injected into the existing %q query value provoked a %d origin error, and a follow-up plain request (path unchanged) was still being served that same error %s later — the cache keyed on the path alone, unaware of the query value that caused it", name, param, poisoned.StatusCode, cpdosTTLWindow),
			Evidence:    fmt.Sprintf("status=%d after a %s meta-character in %q, confirmed again %s later on an unmodified follow-up request", poisoned.StatusCode, name, param, cpdosTTLWindow),
			Metadata:    map[string]string{checkbase.SeverityKey: checkbase.SeverityHigh},
		}, true
	}

	return harnessx.Observation{}, false
}
