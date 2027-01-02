package cmd

import (
	"testing"

	"github.com/cerberauth/reportx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFailOnThreshold(t *testing.T) {
	for in, want := range map[string]int{"info": 1, "LOW": 2, "medium": 3, "high": 4, "critical": 5} {
		got, err := failOnThreshold(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	none, err := failOnThreshold("none")
	require.NoError(t, err)
	assert.Greater(t, none, 5)

	_, err = failOnThreshold("bogus")
	assert.Error(t, err)
}

func TestCompareFindings(t *testing.T) {
	before := []diffFinding{
		{ID: "kept", Title: "kept", Severity: "low", URL: "u"},
		{ID: "rises", Title: "rises", Severity: "low", URL: "u"},
		{ID: "falls", Title: "falls", Severity: "high", URL: "u"},
		{ID: "gone", Title: "gone", Severity: "high", URL: "u"},
	}
	after := []diffFinding{
		{ID: "kept", Title: "kept", Severity: "low", URL: "u"},
		{ID: "rises", Title: "rises", Severity: "critical", URL: "u"},
		{ID: "falls", Title: "falls", Severity: "low", URL: "u"},
		{ID: "new-low", Title: "new-low", Severity: "low", URL: "u"},
		{ID: "new-high", Title: "new-high", Severity: "high", URL: "u"},
	}

	res := compareFindings(before, after, severityRanks["info"], "")
	assert.Len(t, res.Added, 2)
	assert.Len(t, res.Removed, 1)
	assert.Len(t, res.Changed, 2)
	assert.Equal(t, 3, res.Regressions, "two new findings and one severity rise")

	res = compareFindings(before, after, severityRanks["high"], "")
	assert.Equal(t, 2, res.Regressions, "new high and the rise to critical")

	res = compareFindings(before, after, severityRanks["critical"], "")
	assert.Equal(t, 1, res.Regressions)

	none, _ := failOnThreshold("none")
	assert.Zero(t, compareFindings(before, after, none, "").Regressions)
}

func TestCompareFindings_IgnoresCleanFindings(t *testing.T) {
	before := []diffFinding{{ID: "web-cache-deception", Title: "Web Cache Deception", Status: "mitigated"}}
	after := []diffFinding{{ID: "Web cache deception", Title: "Web cache deception", Severity: "high", Status: "active"}}

	res := compareFindings(before, after, 1, "")
	assert.Empty(t, res.Removed, "a finding type that was clean is not a removed finding")
	assert.Len(t, res.Added, 1)

	res = compareFindings(after, before, 1, "")
	assert.Empty(t, res.Added, "a finding type that is now clean is not an added finding")
	assert.Len(t, res.Removed, 1)
	assert.Zero(t, res.Regressions)
}

func TestDiffFinding_SeverityFallsBackToCheckHint(t *testing.T) {
	assert.Equal(t, "low", diffFinding{Extra: map[string]string{"severity": "low"}}.severity())
	assert.Equal(t, "high", diffFinding{Severity: "high", Extra: map[string]string{"severity": "low"}}.severity())
	assert.Equal(t, "info", diffFinding{}.severity())
}

func TestCompareFindingsSkipsLessCertainRegressions(t *testing.T) {
	after := []diffFinding{{ID: "a", Severity: "high", Confidence: "tentative"}, {ID: "b", Severity: "high", Confidence: "firm"}, {ID: "c", Severity: "high"}}
	res := compareFindings(nil, after, severityRanks["info"], reportx.ConfidenceFirm)
	assert.Len(t, res.Added, 3)
	assert.Equal(t, 2, res.Regressions)
}
