package web

import (
	"embed"
	"io/fs"
)

//go:embed templates/*.html static/*
var embeddedFS embed.FS

// TemplatesFS returns the embedded HTML templates filesystem rooted at "templates".
func TemplatesFS() (fs.FS, error) {
	return fs.Sub(embeddedFS, "templates")
}

// StaticFS returns the embedded static assets filesystem rooted at "static".
func StaticFS() (fs.FS, error) {
	return fs.Sub(embeddedFS, "static")
}
