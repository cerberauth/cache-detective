package cmd

import (
	"strings"

	"github.com/cerberauth/reportx/enrich"
)

// redactOptions masks what the user sends with every request wherever the
// evidence holds it, as any of it may be a credential.
func redactOptions(headers, cookies []string) []enrich.RedactOption {
	var names, values []string
	for _, header := range headers {
		name, value, _ := strings.Cut(header, "=")
		names = append(names, strings.TrimSpace(name))
		values = append(values, value)
		if _, token, ok := strings.Cut(value, " "); ok {
			values = append(values, token)
		}
	}
	for _, cookie := range cookies {
		_, value, _ := strings.Cut(cookie, "=")
		values = append(values, value)
	}
	return []enrich.RedactOption{enrich.WithExtraHeaders(names...), enrich.WithSecrets(values...)}
}
