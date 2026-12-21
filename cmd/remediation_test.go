package cmd

import (
	"testing"

	"github.com/cerberauth/reportx"
	"github.com/stretchr/testify/assert"

	"github.com/cerberauth/cache-detective/findings"
)

func TestRemediation_CoversEveryFinding(t *testing.T) {
	for _, def := range findings.Catalog.All() {
		assert.NotEmpty(t, findings.Remediation[def.ID], def.ID)
	}
	assert.Len(t, findings.Remediation, len(findings.Catalog.All()))
}

func TestWithRemediation(t *testing.T) {
	r := &reportx.Report{Findings: []reportx.Finding{
		{Title: "a", Status: reportx.StatusActive, Extra: map[string]string{"finding_id": "web-cache-deception"}},
		{Title: "b", Status: reportx.StatusActive, Remediation: "custom", Extra: map[string]string{"finding_id": "web-cache-deception"}},
		{Title: "c", Status: reportx.StatusMitigated, Extra: map[string]string{"finding_id": "web-cache-deception"}},
		{Title: "d", Status: reportx.StatusActive},
	}}

	out := withRemediation(r)

	assert.Equal(t, findings.Remediation["web-cache-deception"], out.Findings[0].Remediation)
	assert.Equal(t, "custom", out.Findings[1].Remediation)
	assert.Empty(t, out.Findings[2].Remediation)
	assert.Empty(t, out.Findings[3].Remediation)
	assert.Empty(t, r.Findings[0].Remediation, "input report is not modified")
}
