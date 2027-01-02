package cmd

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
)

const scanTargetEnv = "CACHE_DETECTIVE_TEST_SCAN_TARGET"

func TestScanExitCode(t *testing.T) {
	if target := os.Getenv(scanTargetEnv); target != "" {
		os.Args = []string{"cache-detective", "scan", "--url", target, "--sqa-opt-out"}
		Execute("test", "test", "test")
		return
	}

	findings := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=600")
		w.Header().Set("Set-Cookie", "session=e2e")
	}))
	defer findings.Close()
	clean := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
	}))
	defer clean.Close()
	unreachable := httptest.NewServer(http.NotFoundHandler())
	unreachable.Close()

	for name, c := range map[string]struct {
		target string
		code   int
	}{
		"scan with findings": {findings.URL, 0},
		"clean scan":         {clean.URL, 0},
		"technical error":    {unreachable.URL, 1},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestScanExitCode$") //nolint:gosec // the test binary itself
			cmd.Env = append(os.Environ(), scanTargetEnv+"="+c.target)
			out, err := cmd.CombinedOutput()

			code := 0
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				code = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != c.code {
				t.Errorf("exit code = %d, want %d\n%s", code, c.code, out)
			}
		})
	}
}
