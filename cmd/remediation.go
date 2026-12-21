package cmd

import (
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/x/reportx/harnessreport"

	"github.com/cerberauth/cache-detective/findings"
)

// remediationFormatter fills in the remediation guidance of each finding of
// a known type before the wrapped formatter renders the report.
type remediationFormatter struct {
	reportx.Formatter
}

func (f remediationFormatter) Format(r *reportx.Report) ([]byte, error) {
	return f.Formatter.Format(withRemediation(r))
}

// withRemediation returns a copy of r whose findings carry the remediation of
// their finding type, unless they already have one.
func withRemediation(r *reportx.Report) *reportx.Report {
	out := *r
	out.Findings = make([]reportx.Finding, len(r.Findings))
	for i, f := range r.Findings {
		if f.Remediation == "" && f.Status != reportx.StatusMitigated {
			f.Remediation = findings.Remediation[f.Extra["finding_id"]]
		}
		out.Findings[i] = f
	}
	return &out
}

func withRemediationSinks(sinks []harnessreport.Sink) []harnessreport.Sink {
	out := make([]harnessreport.Sink, len(sinks))
	for i, s := range sinks {
		s.Formatter = remediationFormatter{s.Formatter}
		out[i] = s
	}
	return out
}
