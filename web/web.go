// Package web holds the embedded static files for the loopback OkCert Web UI.
package web

import "embed"

//go:embed index.html ok-theme.css app.css app.js icon.svg
var Files embed.FS
