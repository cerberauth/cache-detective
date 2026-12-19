package cmd

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCatalogCmd(t *testing.T) {
	cmd := newCatalogCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"show", "authenticated-response-cacheable"})
	require.NoError(t, cmd.Execute())
	assert.Contains(t, out.String(), "authenticated-response-cacheable")
}
