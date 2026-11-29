// Package web exposes the static Vraxter Web UI bundle embedded via //go:embed
// so the unified vraxter binary can serve it offline with zero external runtime assets.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var distFS embed.FS

// Assets returns the rooted fs.FS pointing directly at web/dist/, ready for
// http.FileServer(http.FS(assets)).
func Assets() (fs.FS, error) {
	return fs.Sub(distFS, "dist")
}
