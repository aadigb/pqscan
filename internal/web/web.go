// Package web holds the embedded pages and static files.
package web

import "embed"

// Files is the site: templates and static assets.
//
//go:embed templates static
var Files embed.FS
