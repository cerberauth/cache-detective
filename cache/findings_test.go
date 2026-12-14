package cache_test

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/cache-detective/cache"
	"github.com/cerberauth/cache-detective/findings"
)

func TestFindings_CatalogIsValid(t *testing.T) {
	require.NoError(t, findings.Catalog.Validate())
	for _, def := range findings.Catalog.All() {
		assert.NoError(t, def.ValidateCVSS(), def.ID)
	}
}

func TestChecks_EveryFindingIsReported(t *testing.T) {
	reported := map[harnessx.FindingID]bool{}
	for _, c := range cache.Checks() {
		for _, f := range c.Findings {
			reported[f.ID] = true
		}
	}
	for _, def := range findings.Catalog.All() {
		assert.True(t, reported[harnessx.FindingID(def.ID)], "finding %s is reported by no check", def.ID)
	}
}
