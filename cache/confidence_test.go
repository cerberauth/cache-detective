package cache_test

import (
	"testing"

	"github.com/cerberauth/cache-detective/cache"
)

func TestEveryCheckReportingFindingsHasAConfidence(t *testing.T) {
	for _, c := range cache.Checks() {
		if !c.Internal && len(c.Findings) > 0 && c.Confidence == "" {
			t.Errorf("%s has no default confidence", c.ID)
		}
	}
}
