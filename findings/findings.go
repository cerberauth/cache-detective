// Package findings holds the finding types cache-detective's checks report, one
// definition file per finding.
package findings

import (
	"embed"

	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed *.yaml
var files embed.FS

// Catalog is the cache-detective finding catalog.
var Catalog = checkdef.MustLoadCatalog("findings", files, "*.yaml")
