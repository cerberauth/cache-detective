package cmd

import (
	"github.com/cerberauth/x/cobrax/catalog"
	"github.com/spf13/cobra"

	"github.com/cerberauth/cache-detective/cache"
	"github.com/cerberauth/cache-detective/findings"
)

func newCatalogCmd() *cobra.Command {
	engine, err := cache.NewEngine()
	if err != nil {
		panic(err)
	}
	return catalog.NewCommand(catalog.New(name, engine, catalog.Findings(findings.Catalog)...))
}
