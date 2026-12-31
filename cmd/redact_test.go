package cmd

import (
	"testing"

	"github.com/cerberauth/reportx/enrich"
	"github.com/cerberauth/reportx/evidence"
	"github.com/stretchr/testify/assert"
)

func TestRedactOptions(t *testing.T) {
	ev := &evidence.HTTPEvidence{
		RequestHeaders: map[string][]string{"X-Token": {"k3y-value"}},
		ResponseBody:   []byte("echo k3y-value and s3ssion-value"),
	}

	enrich.RedactCredentials(ev, redactOptions([]string{"X-Token=k3y-value"}, []string{"session=s3ssion-value"})...)

	assert.Equal(t, enrich.RedactedValue, ev.RequestHeaders["X-Token"][0])
	assert.NotContains(t, string(ev.ResponseBody), "value")
}

func TestRedactOptionsMaskATokenWithoutItsScheme(t *testing.T) {
	ev := &evidence.HTTPEvidence{ResponseBody: []byte("echo t0ken-value")}

	enrich.RedactCredentials(ev, redactOptions([]string{"Authorization=Bearer t0ken-value"}, nil)...)

	assert.NotContains(t, string(ev.ResponseBody), "t0ken-value")
}
