package cmd

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"time"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/probe"
	"github.com/cerberauth/harnessx/reporters"
	cobrareportx "github.com/cerberauth/x/cobrax/reportx"
	"github.com/cerberauth/x/reportx/harnessreport"
	"github.com/cerberauth/x/telemetryx"
	"github.com/cerberauth/x/telemetryx/scanmetrics"
	"github.com/getargvio/argvio-go"
	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel"
	"golang.org/x/time/rate"

	cache "github.com/cerberauth/cache-detective/cache"
	"github.com/cerberauth/cache-detective/cache/checkbase"
	"github.com/cerberauth/cache-detective/cache/crawl"
)

var (
	scanURL               string
	scanListFile          string
	scanSitemapURL        string
	scanHARFile           string
	scanHARReplay         bool
	scanCrawl             bool
	scanPathPrefix        string
	scanMaxPages          int
	scanCrawlDelay        time.Duration
	scanRateLimit         float64
	scanRespectRobots     bool
	scanMethod            string
	scanHeaders           []string
	scanCookies           []string
	scanBearer            string
	scanAuthProfiles      string
	scanMaxRetries        int
	scanRetryDelay        time.Duration
	scanRequestCount      int
	scanRequestInterval   time.Duration
	scanTimeout           time.Duration
	scanStaleWindowWait   time.Duration
	scanAggressive        bool
	scanMaxAggressive     int
	scanEnableSmuggling   bool
	scanCacheBusterMode   string
	scanCacheBusterParam  string
	scanCacheBusterHeader string
	scanUnkeyedWordlist   string
	scanMaxConcurrency    int
	scanMaxResourceConc   int
	scanShortCircuit      string
	scanBudget            int
)

var scanOtelName = "github.com/cerberauth/cache-detective/cmd/scan"

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Analyze cacheability and live cache behavior for one or more URLs",
	Long: `Probes one or more URLs to determine:

  • whether each response is cacheable per HTTP semantics (RFC 9111)
  • whether it is actually being cached (live HIT/MISS/STALE state)
  • how the fronting CDN/reverse proxy identifies itself and handles the
    cache key (Vary, query strings, cookies, custom headers)

The resource list is resolved from exactly one of --url, --list, --sitemap,
or --har (--crawl turns --url into a same-origin crawl start).

Security-focused checks (cache poisoning / cache deception probing) are
opt-in via --aggressive, since a positive result means the check just
demonstrated it can plant content in a shared cache other users may be
served. --max-aggressive-requests hard-caps how many extra requests any one
aggressive check issues per resource, even with --aggressive set. Every
aggressive check isolates its poison/confirm request pairs from the
resource's real, canonical cache entry with a per-attempt cache-buster
(--cache-buster-mode/--cache-buster-param/--cache-buster-header), so testing
doesn't poison real users.

The request-smuggling/desync probe is gated a second time, behind
--enable-smuggling on top of --aggressive: it opens its own raw connections
and sends requests a conforming server should reject, so even under
--aggressive it stays off by default.

Use only against systems you own or have explicit written permission to test.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()

		resources, target, err := resolveResources(ctx)
		if err != nil {
			return err
		}
		if len(resources) == 0 {
			return fmt.Errorf("no resources to scan")
		}

		switch harnessx.ShortCircuitMode(scanShortCircuit) {
		case harnessx.ShortCircuitOff, harnessx.ShortCircuitShadow, harnessx.ShortCircuitOn:
		default:
			return fmt.Errorf("--short-circuit must be one of: off, shadow, on")
		}

		switch checkbase.CacheBusterMode(scanCacheBusterMode) {
		case checkbase.CacheBusterQuery, checkbase.CacheBusterHeader, checkbase.CacheBusterBoth:
		default:
			return fmt.Errorf("--cache-buster-mode must be one of: query, header, both")
		}

		var authProfiles map[string]checkbase.AuthProfile
		if scanAuthProfiles != "" {
			authProfiles, err = checkbase.LoadAuthProfiles(scanAuthProfiles)
			if err != nil {
				return err
			}
		}

		var unkeyedWordlist []string
		if scanUnkeyedWordlist != "" {
			unkeyedWordlist, err = checkbase.LoadWordlistFile(scanUnkeyedWordlist)
			if err != nil {
				return err
			}
		}

		pctx := checkbase.ProbeCtx{
			Probe:                 probe.New(probeOptions()...),
			Method:                scanMethod,
			Headers:               parseHeaders(scanHeaders),
			Cookies:               parseCookies(scanCookies),
			BearerToken:           scanBearer,
			AuthProfiles:          authProfiles,
			RequestCount:          scanRequestCount,
			RequestInterval:       scanRequestInterval,
			Timeout:               scanTimeout,
			StaleWindowMaxWait:    scanStaleWindowWait,
			Aggressive:            scanAggressive,
			MaxAggressiveRequests: scanMaxAggressive,
			EnableSmuggling:       scanEnableSmuggling,
			CacheBuster: checkbase.CacheBusterConfig{
				Mode:       checkbase.CacheBusterMode(scanCacheBusterMode),
				QueryParam: scanCacheBusterParam,
				HeaderName: scanCacheBusterHeader,
			},
			UnkeyedInputWordlist: unkeyedWordlist,
			Resources:            resources,
		}

		sinks, cleanup, err := cobrareportx.SinksFromFlags(cmd)
		if err != nil {
			return err
		}
		defer cleanup()
		sinks = withRemediationSinks(sinks)

		showAllFindings, err := cobrareportx.ShowAllFindingsFromFlags(cmd)
		if err != nil {
			return err
		}

		minConfidence, err := cobrareportx.MinConfidenceFromFlags(cmd)
		if err != nil {
			return err
		}

		reportxReporter := harnessreport.New(ctx, harnessreport.Config{
			ToolName:        name,
			ToolVersion:     toolVersion,
			Title:           "Cache Behavior Scan",
			Sinks:           sinks,
			Checks:          cache.Checks(),
			ShowAllFindings: showAllFindings,
			MinConfidence:   minConfidence,
			RedactOptions:   redactOptions(scanHeaders, scanCookies),
		})

		resourcesPerScan.Record(ctx, float64(len(resources)), resourceSource())

		otelReporter, _ := reporters.NewOTelReporter(
			ctx,
			otel.Tracer(scanOtelName),
			telemetryx.GetMeterProvider().Meter(scanOtelName),
			reporters.WithPrefix("cache.scan"),
		)
		metricsReporter := scanmetrics.New(ctx, scanmetrics.Config{Checks: cache.Checks()})
		summary, err := cache.ScanAll(ctx, target, cache.ScanOptions{
			ProbeCtx:               pctx,
			Reporters:              []harnessx.Reporter{otelReporter, reportxReporter, metricsReporter},
			MaxConcurrency:         scanMaxConcurrency,
			MaxResourceConcurrency: scanMaxResourceConc,
			RunOptions: []harnessx.RunOption{
				harnessx.WithShortCircuit(harnessx.ShortCircuitMode(scanShortCircuit)),
				harnessx.WithBudget(scanBudget),
			},
		})
		if err != nil {
			return fmt.Errorf("scanning: %w", err)
		}

		if err := reportxReporter.Err(); err != nil {
			return fmt.Errorf("reporting: %w", err)
		}

		if summary.Failed > 0 {
			telemetryx.Exit(cmd, 1)
		}
		return nil
	},
}

// resourcesPerScan is how many resources each scan covers, by where they
// came from (Argvio catalog).
var resourcesPerScan = argvio.NewValue("scan.resources", argvio.WithUnit(argvio.UnitCount), argvio.Dims("source"))

// resourceSource names the flag the scanned resources came from.
func resourceSource() string {
	switch {
	case scanListFile != "":
		return "list"
	case scanSitemapURL != "":
		return "sitemap"
	case scanHARFile != "":
		return "har"
	case scanCrawl:
		return "crawl"
	default:
		return "url"
	}
}

func resolveResources(ctx context.Context) ([]checkbase.ResourceSpec, string, error) {
	// --crawl is a mode of --url (the crawl's start page), not a separate
	// source, so --url and --crawl together count as one.
	set := 0
	for _, v := range []string{scanURL, scanListFile, scanSitemapURL, scanHARFile} {
		if v != "" {
			set++
		}
	}
	if set != 1 {
		return nil, "", fmt.Errorf("exactly one of --url, --list, --sitemap, --har must be set")
	}
	if scanHARReplay && scanHARFile == "" {
		return nil, "", fmt.Errorf("--har-replay-headers requires --har")
	}
	if scanCrawl && scanURL == "" {
		return nil, "", fmt.Errorf("--crawl requires --url as the crawl's start page")
	}
	if scanMaxPages < 0 || scanCrawlDelay < 0 || scanRateLimit < 0 {
		return nil, "", fmt.Errorf("--max-pages, --crawl-delay and --rate-limit must not be negative")
	}

	switch {
	case scanCrawl:
		found, err := crawl.Crawl(ctx, scanURL, crawl.Options{
			Scope:         crawl.Scope{PathPrefix: scanPathPrefix},
			MaxPages:      scanMaxPages,
			RequestDelay:  scanCrawlDelay,
			RespectRobots: scanRespectRobots,
		})
		if err != nil {
			return nil, "", err
		}
		return crawl.FromURLs(found), scanURL, nil
	case scanListFile != "":
		specs, err := crawl.FromListFile(scanListFile)
		if err != nil {
			return nil, "", err
		}
		return specs, scanListFile, nil
	case scanSitemapURL != "":
		specs, err := crawl.FromSitemap(ctx, http.DefaultClient, scanSitemapURL)
		if err != nil {
			return nil, "", err
		}
		if scanPathPrefix != "" {
			if specs, err = crawl.FilterScope(specs, scanSitemapURL, crawl.Scope{PathPrefix: scanPathPrefix}); err != nil {
				return nil, "", err
			}
		}
		return specs, scanSitemapURL, nil
	case scanHARFile != "":
		specs, err := crawl.FromHAR(scanHARFile, crawl.HAROptions{ReplayRequestHeaders: scanHARReplay})
		if err != nil {
			return nil, "", err
		}
		return specs, scanHARFile, nil
	default:
		return []checkbase.ResourceSpec{{ID: "root", URL: scanURL}}, scanURL, nil
	}
}

// probeOptions builds the shared probe's options, adding a global
// requests-per-second limiter across all concurrent resources when
// --rate-limit is set.
func probeOptions() []probe.Option {
	opts := []probe.Option{probe.WithMaxRetries(scanMaxRetries), probe.WithRetryDelay(scanRetryDelay), probe.WithTimeout(scanTimeout)}
	if scanRateLimit > 0 {
		burst := int(math.Ceil(scanRateLimit))
		opts = append(opts, probe.WithRateLimiter(rate.NewLimiter(rate.Limit(scanRateLimit), burst)))
	}
	return opts
}

func parseHeaders(raw []string) map[string][]string {
	out := map[string][]string{}
	for _, h := range raw {
		k, v, ok := cutKV(h)
		if !ok {
			continue
		}
		out[k] = append(out[k], v)
	}
	return out
}

func parseCookies(raw []string) []checkbase.Cookie {
	out := make([]checkbase.Cookie, 0, len(raw))
	for _, c := range raw {
		k, v, ok := cutKV(c)
		if !ok {
			continue
		}
		out = append(out, checkbase.Cookie{Name: k, Value: v})
	}
	return out
}

func cutKV(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '=' {
			return s[:i], s[i+1:], true
		}
	}
	return "", "", false
}

func init() {
	scanCmd.Flags().StringVar(&scanURL, "url", "", "Single target URL to scan")
	scanCmd.Flags().StringVar(&scanListFile, "list", "", "Path to a newline-delimited list of URLs")
	scanCmd.Flags().StringVar(&scanSitemapURL, "sitemap", "", "URL of a sitemap.xml to scan")
	scanCmd.Flags().StringVar(&scanHARFile, "har", "", "Path to a .har file to import GET/HEAD requests from")
	scanCmd.Flags().BoolVar(&scanHARReplay, "har-replay-headers", false, "Replay each --har entry's recorded request headers and cookies (including any session tokens in the capture); explicit --header/--cookie/--bearer still override them by name")
	scanCmd.Flags().BoolVar(&scanCrawl, "crawl", false, "Crawl same-origin links starting from --url instead of scanning it alone")
	scanCmd.Flags().StringVar(&scanPathPrefix, "path-prefix", "", "Restrict --crawl (and --sitemap) to URLs under this path prefix")
	scanCmd.Flags().IntVar(&scanMaxPages, "max-pages", 50, "Maximum pages to discover with --crawl")
	scanCmd.Flags().DurationVar(&scanCrawlDelay, "crawl-delay", 0, "Delay between page fetches during --crawl")
	scanCmd.Flags().Float64Var(&scanRateLimit, "rate-limit", 0, "Maximum probe requests per second across all concurrent resources (0 = unlimited)")
	scanCmd.Flags().BoolVar(&scanRespectRobots, "respect-robots", true, "Honor robots.txt Disallow rules for \"*\" during --crawl")
	scanCmd.Flags().StringVar(&scanMethod, "method", "GET", "HTTP method to test")
	scanCmd.Flags().StringArrayVar(&scanHeaders, "header", nil, "Custom request header \"Name=Value\" (repeatable)")
	scanCmd.Flags().StringArrayVar(&scanCookies, "cookie", nil, "Cookie \"name=value\" to send with every request (repeatable)")
	scanCmd.Flags().StringVar(&scanBearer, "bearer", "", "Bearer token for authenticated cache testing")
	scanCmd.Flags().StringVar(&scanAuthProfiles, "auth-profiles", "", "Path to a JSON file mapping target origin (scheme://host[:port]) to per-origin headers/cookies/bearer, overriding --header/--cookie/--bearer for matching resources")
	scanCmd.Flags().IntVar(&scanMaxRetries, "max-retries", 0, "Maximum retry attempts per probe request on transient failures (0 = no retries)")
	scanCmd.Flags().DurationVar(&scanRetryDelay, "retry-delay", 500*time.Millisecond, "Base delay between retry attempts (grows with backoff, honors Retry-After)")
	scanCmd.Flags().IntVar(&scanRequestCount, "requests", 3, "Probe requests issued per resource for live cache-state detection")
	scanCmd.Flags().DurationVar(&scanRequestInterval, "interval", 500*time.Millisecond, "Delay between consecutive probe requests to the same resource")
	scanCmd.Flags().DurationVar(&scanTimeout, "timeout", 15*time.Second, "Per-request timeout")
	scanCmd.Flags().DurationVar(&scanStaleWindowWait, "stale-window-max-wait", 30*time.Second, "Maximum time to wait for a resource to enter its declared stale-while-revalidate window before giving up on actively confirming it")
	scanCmd.Flags().BoolVar(&scanAggressive, "aggressive", false, "Enable cache poisoning/deception probing (§5) — opt-in since it intentionally probes for exploitable cache behavior")
	scanCmd.Flags().IntVar(&scanMaxAggressive, "max-aggressive-requests", 10, "Hard cap on extra probe requests per resource for --aggressive checks (and the read-only vary-key check); the cache-key-explosion check needs at least 21")
	scanCmd.Flags().BoolVar(&scanEnableSmuggling, "enable-smuggling", false, "Additionally enable the request-smuggling/desync probe (requires --aggressive too) — higher blast-radius than the rest of §5: it opens raw connections and deliberately sends requests a conforming server should reject, watching for a hung backend")
	scanCmd.Flags().StringVar(&scanCacheBusterMode, "cache-buster-mode", "query", "How --aggressive checks isolate poison/confirm requests from the resource's real cache entry: \"query\", \"header\", or \"both\"")
	scanCmd.Flags().StringVar(&scanCacheBusterParam, "cache-buster-param", "cd_cachebuster", "Query parameter name used in \"query\"/\"both\" cache-buster mode")
	scanCmd.Flags().StringVar(&scanCacheBusterHeader, "cache-buster-header", "X-Cache-Detective-Buster", "Request header name used in \"header\"/\"both\" cache-buster mode")
	scanCmd.Flags().StringVar(&scanUnkeyedWordlist, "unkeyed-wordlist", "", "Path to a newline-delimited wordlist of extra candidate names to supplement the bundled header/cookie/query-parameter unkeyed-input mining wordlists (--aggressive)")
	scanCmd.Flags().IntVar(&scanMaxConcurrency, "max-concurrency", 0, "Maximum concurrent checks (default: number of CPUs)")
	scanCmd.Flags().IntVar(&scanMaxResourceConc, "max-resource-concurrency", 0, "Maximum concurrent resources per check (default: number of CPUs)")
	scanCmd.Flags().StringVar(&scanShortCircuit, "short-circuit", string(harnessx.ShortCircuitOff), "Skip checks whose findings are already found on the resource: off, shadow (run everything and record what would be skipped) or on")
	scanCmd.Flags().IntVar(&scanBudget, "budget", 0, "Maximum number of requests the scan may send, cheapest and most useful checks first (0 = unlimited)")

	cobrareportx.RegisterFormatFlags(scanCmd)
	cobrareportx.RegisterTransportFlags(scanCmd)
	cobrareportx.RegisterConfidenceFlag(scanCmd)
}
