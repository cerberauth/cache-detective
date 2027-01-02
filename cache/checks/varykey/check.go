// Package varykey implements §4 of cache-detective: probing what varies
// the cache key. It tests the declared Vary header for correctness, and
// tests undeclared inputs (Accept-Encoding, Accept-Language, User-Agent,
// and a custom header) for whether they're actually keyed — i.e. whether
// two requests that differ only in that input get different cached
// responses.
//
// Every probe here issues extra requests to the live target beyond the
// single baseline request. It's read-only from the target's point of view
// (it never injects content a poisoned cache would later replay — that's
// §5/security's job) so it runs by default, but honors
// ProbeCtx.MaxAggressiveRequests as a hard cap on probe count per resource
// regardless of Aggressive.
package varykey

import (
	"context"
	_ "embed"
	"fmt"
	"net/http"
	"strings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"

	"github.com/cerberauth/cache-detective/cache/cdn"
	"github.com/cerberauth/cache-detective/cache/checkbase"
	"github.com/cerberauth/cache-detective/findings"
)

// Def describes the cache-key & Vary analysis check.
//
//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("varykey", checkYAML)

// Check runs cache-key analysis against each discovered resource.
var Check = checkdef.NewResourceCheck(Def, run)

// Probe is one input dimension tested for cache-key inclusion.
type Probe struct {
	Dimension string // e.g. "accept-encoding", "accept-language", "user-agent", "custom-header"
	Declared  bool   // present in the response's declared Vary header
	Keyed     bool   // true when varying this input produced a different cached response
	Evidence  string

	// confidence, decisive and baseline prove an undeclared input.
	confidence harnessx.Confidence
	decisive   checkbase.Exchange
	baseline   checkbase.Exchange
}

// Result is the cache-key analysis outcome for one resource.
type Result struct {
	DeclaredVary []string
	Probes       []Probe
}

var dimensions = []struct {
	name   string
	header http.Header
	// raw sends the probe through DoRaw instead of Do — needed for
	// "user-agent" since Probe.RoundTrip always overwrites that header.
	raw bool
}{
	{name: "accept-encoding", header: http.Header{"Accept-Encoding": {"br"}}},
	{name: "accept-language", header: http.Header{"Accept-Language": {"fr-FR"}}},
	{name: "user-agent", header: http.Header{"User-Agent": {"cache-detective-varykey-probe/1.0"}}, raw: true},
	{name: "custom-header", header: http.Header{"X-Cache-Detective-Probe": {"1"}}},
}

func run(ctx context.Context, target harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
	pctx := target.Data.(*checkbase.ProbeCtx)

	baseReq, err := checkbase.NewRequest(ctx, resource.URL, pctx, nil)
	if err != nil {
		return harnessx.Result{}, err
	}
	base, err := checkbase.Do(ctx, pctx, baseReq)
	if err != nil {
		return harnessx.Result{}, err
	}

	res := Result{DeclaredVary: parseVary(base.Header.Get("Vary"))}

	budget := pctx.MaxAggressiveRequests
	for _, dim := range dimensions {
		if budget <= 0 {
			break
		}
		budget--

		req, err := checkbase.NewRequest(ctx, resource.URL, pctx, dim.header)
		if err != nil {
			continue
		}
		doFn := checkbase.Do
		if dim.raw {
			doFn = checkbase.DoRaw
		}
		ex, err := doFn(ctx, pctx, req)
		if err != nil {
			continue
		}

		declared := containsFold(res.DeclaredVary, dim.name)
		observedDiff := differs(base, ex)
		var confidence harnessx.Confidence
		if observedDiff && !declared {
			// a response changing on its own would not differ twice
			confidence, observedDiff = ex.Confirm(ctx, harnessx.ConfidenceTentative, func(again checkbase.Exchange) bool {
				return differs(base, again)
			})
		}
		res.Probes = append(res.Probes, Probe{
			confidence: confidence,
			decisive:   ex,
			baseline:   base,
			Dimension:  dim.name,
			Declared:   declared,
			Keyed:      observedDiff,
			Evidence:   fmt.Sprintf("declared in Vary: %v, observed response change: %v", declared, observedDiff),
		})
	}

	// Cookie is only probed when the caller supplied at least one (e.g.
	// --cookie session=alice), since a scan with no cookies has nothing to
	// vary the value of. Every configured cookie's value is perturbed at
	// once (rather than added via the generic `dimensions` header-overwrite
	// path, which would replace rather than vary it) and compared against
	// the same-cookie baseline response.
	if budget > 0 && len(checkbase.EffectiveCookies(resource.URL, pctx)) > 0 {
		req, err := cookieProbeRequest(ctx, resource.URL, pctx)
		if err == nil {
			ex, err := checkbase.Do(ctx, pctx, req)
			if err == nil {
				declared := containsFold(res.DeclaredVary, "cookie")
				observedDiff := differs(base, ex)
				var confidence harnessx.Confidence
				if observedDiff && !declared {
					confidence, observedDiff = ex.Confirm(ctx, harnessx.ConfidenceTentative, func(again checkbase.Exchange) bool {
						return differs(base, again)
					})
				}
				res.Probes = append(res.Probes, Probe{
					confidence: confidence,
					decisive:   ex,
					baseline:   base,
					Dimension:  "cookie",
					Declared:   declared,
					Keyed:      observedDiff,
					Evidence:   fmt.Sprintf("declared in Vary: %v, observed response change: %v", declared, observedDiff),
				})
			}
		}
	}

	obs := findingsFrom(res, resource.ID)
	obs = append(obs, credentialLeakFindings(ctx, pctx, resource, base, &budget)...)
	return harnessx.Result{Data: res, Observations: obs}, nil
}

// credentialLeakFindings checks the cache-key input the Vary probes above
// can't: the caller's own credentials. Authorization (and Cookie) are never
// "varied" there, since a cache that ignores them doesn't change the
// response for a different *valid* value — it hands the first caller's
// response to anyone, including a caller with no credentials at all.
//
// So: repeat the request with Authorization/Cookie stripped. If that comes
// back byte-identical to the authenticated response, either the content is
// public (origin ignores credentials) or a cache replayed it. A second
// stripped request against a cache-buster-isolated URL, which no cache entry
// can answer, tells the two apart: it only matches again when the origin
// really does serve this content to anyone.
func credentialLeakFindings(ctx context.Context, pctx *checkbase.ProbeCtx, resource harnessx.Resource, base checkbase.Exchange, budget *int) []harnessx.Observation {
	if *budget < 2 || base.StatusCode/100 != 2 || len(base.Body) == 0 {
		return nil
	}
	probeReq, err := checkbase.NewRequest(ctx, resource.URL, pctx, nil)
	if err != nil || (probeReq.Header.Get("Authorization") == "" && probeReq.Header.Get("Cookie") == "") {
		return nil
	}

	*budget--
	anon, err := anonymousExchange(ctx, pctx, resource.URL, nil)
	if err != nil || anon.StatusCode != base.StatusCode || string(anon.Body) != string(base.Body) {
		return nil
	}

	buster, err := checkbase.NewCacheBusterProbe(resource.URL, pctx)
	if err != nil {
		return nil
	}
	*budget--
	isolated, err := anonymousExchange(ctx, pctx, buster.URL, buster.Header)
	if err != nil {
		return nil
	}

	finding := func(severity string, level harnessx.Confidence, description string) []harnessx.Observation {
		confidence, confirmed := anon.Confirm(ctx, level, func(again checkbase.Exchange) bool {
			return again.StatusCode == base.StatusCode && string(again.Body) == string(base.Body)
		})
		if !confirmed {
			return nil
		}
		return []harnessx.Observation{{
			CheckID:    checkbase.CheckIDVaryKey,
			FindingID:  "authenticated-response-served-to-unauthenticated-request",
			ResourceID: resource.ID,
			Title:      "Authenticated response served to unauthenticated request",
			Confidence: confidence,
			// the answer holds what the credentials give access to
			Exchange:      anon.Withheld(),
			Baseline:      isolated.Withheld(),
			Description:   description,
			Evidence:      fmt.Sprintf("status=%d, %d-byte body identical with and without credentials; cache state on the credential-less request: %s", anon.StatusCode, len(anon.Body), cdn.Detect(anon.Header).State),
			Metadata:      map[string]string{checkbase.SeverityKey: severity},
			Informational: severity == checkbase.SeverityInfo,
		}}
	}

	switch {
	case isolated.StatusCode != anon.StatusCode || string(isolated.Body) != string(anon.Body):
		return finding(checkbase.SeverityCritical, harnessx.ConfidenceConfirmed, "a request with no Authorization/Cookie received the authenticated response, but the same credential-less request against a cache-buster-isolated URL did not — the origin withholds this content from anonymous callers and a cache in front of it replayed it anyway, so credentials aren't part of its cache key")
	case cdn.Detect(anon.Header).State == cdn.StateHit && cdn.Detect(isolated.Header).State == cdn.StateHit:
		return finding(checkbase.SeverityHigh, harnessx.ConfidenceFirm, "a request with no Authorization/Cookie was served the authenticated response from cache (HIT). The cache-buster-isolated request was a HIT too, so the cache ignores the query string and the origin's behavior for anonymous callers couldn't be observed in isolation — treat as a probable credential-less cache hit, and confirm the content is meant to be public")
	}
	return nil
}

// anonymousExchange issues a request built like every other probe, minus the
// Authorization and Cookie headers. Other configured headers are kept: with
// no way to tell which are credentials, only the two standard ones are
// stripped, which under-reports (never over-reports) for custom API-key
// headers.
func anonymousExchange(ctx context.Context, pctx *checkbase.ProbeCtx, url string, extra http.Header) (checkbase.Exchange, error) {
	req, err := checkbase.NewRequest(ctx, url, pctx, extra)
	if err != nil {
		return checkbase.Exchange{}, err
	}
	req.Header.Del("Authorization")
	req.Header.Del("Cookie")
	return checkbase.Do(ctx, pctx, req)
}

func findingsFrom(res Result, resourceID string) []harnessx.Observation {
	var obs []harnessx.Observation
	for _, p := range res.Probes {
		switch {
		case p.Keyed && !p.Declared:
			obs = append(obs, harnessx.Observation{
				CheckID:     checkbase.CheckIDVaryKey,
				FindingID:   "undeclared-cache-key-input",
				ResourceID:  resourceID,
				Title:       fmt.Sprintf("Undeclared cache-key input: %s", p.Dimension),
				Confidence:  p.confidence,
				Exchange:    p.decisive.Headers(),
				Baseline:    p.baseline.Headers(),
				Description: fmt.Sprintf("varying %s changed the response, but it is not declared in Vary — a cache-poisoning surface if the value is attacker-controlled", p.Dimension),
				Evidence:    p.Evidence,
				Metadata:    map[string]string{checkbase.SeverityKey: checkbase.SeverityMedium},
			})
		case !p.Keyed && p.Declared:
			obs = append(obs, harnessx.Observation{
				CheckID:       checkbase.CheckIDVaryKey,
				ResourceID:    resourceID,
				Title:         fmt.Sprintf("Declared Vary dimension has no observed effect: %s", p.Dimension),
				Description:   fmt.Sprintf("%s is declared in Vary, but varying it produced no observable difference — likely inflates cache fragmentation for no benefit", p.Dimension),
				Evidence:      p.Evidence,
				Metadata:      map[string]string{checkbase.SeverityKey: checkbase.SeverityInfo},
				Informational: true,
			})
		}
	}
	return obs
}

// differs reports whether two exchanges look like different cache entries:
// a different cdn.Detect raw cache-status value, or a different response
// body.
func differs(a, b checkbase.Exchange) bool {
	da, db := cdn.Detect(a.Header), cdn.Detect(b.Header)
	if da.RawValue != "" && db.RawValue != "" && da.RawValue != db.RawValue {
		return true
	}
	return string(a.Body) != string(b.Body)
}

func parseVary(header string) []string {
	if header == "" {
		return nil
	}
	parts := strings.Split(header, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// cookieProbeRequest builds a request identical to the baseline except every
// configured cookie's value carries a "-cd-probe" suffix, so a shared cache
// that keys purely on path (ignoring Cookie) can be caught serving one
// caller's cookie-dependent content to another.
func cookieProbeRequest(ctx context.Context, url string, pctx *checkbase.ProbeCtx) (*http.Request, error) {
	req, err := checkbase.NewRequest(ctx, url, pctx, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Del("Cookie")
	for _, c := range checkbase.EffectiveCookies(url, pctx) {
		req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value + "-cd-probe"}) //nolint:gosec // G124: outgoing probe cookie, not a response cookie
	}
	return req, nil
}

func containsFold(list []string, want string) bool {
	for _, v := range list {
		if strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}
