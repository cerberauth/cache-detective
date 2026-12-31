package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/cerberauth/reportx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDiffIgnoresTentativeRegressions(t *testing.T) {
	dir := t.TempDir()
	before, after := filepath.Join(dir, "before.json"), filepath.Join(dir, "after.json")
	require.NoError(t, os.WriteFile(before, []byte(`{"findings":[]}`), 0o600))
	require.NoError(t, os.WriteFile(after, []byte(`{"findings":[{"id":"a","severity":"high","confidence":"tentative"}]}`), 0o600))

	root := NewRootCmd("test", "", "")
	root.SetArgs([]string{"diff", before, after, "--sqa-opt-out"})
	require.NoError(t, root.Execute())

	root.SetArgs([]string{"diff", before, after, "--sqa-opt-out", "--min-confidence", "certain"})
	assert.Error(t, root.Execute())
}

func TestScanWritesConfidence(t *testing.T) {
	resetScanInputs(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("Set-Cookie", "session=1")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	out := filepath.Join(t.TempDir(), "report.json")
	root := NewRootCmd("test", "", "")
	root.SetArgs([]string{"scan", "--url", srv.URL, "--requests", "1", "--quiet", "--output", out, "--min-confidence", "confirmed", "--sqa-opt-out"})
	require.NoError(t, root.Execute())

	data, err := os.ReadFile(out)
	require.NoError(t, err)
	var report struct {
		Findings []struct {
			Title      string             `json:"title"`
			Confidence reportx.Confidence `json:"confidence"`
		} `json:"findings"`
	}
	require.NoError(t, json.Unmarshal(data, &report))
	confidences := map[string]reportx.Confidence{}
	for _, f := range report.Findings {
		confidences[f.Title] = f.Confidence
	}
	assert.Equal(t, reportx.ConfidenceConfirmed, confidences["Cacheable response sets a cookie"])
}
