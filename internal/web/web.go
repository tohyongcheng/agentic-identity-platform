// Package web serves the UI: server-rendered HTML + static assets.
// The UI calls the same /v1 API as any other client, so local mode and
// team-server mode share one UI and one API contract.
package web

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed templates/index.html
var templatesFS embed.FS

//go:embed static/*
var staticFS embed.FS

func Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/ui", func(w http.ResponseWriter, r *http.Request) {
		b, err := templatesFS.ReadFile("templates/index.html")
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(b)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/ui", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})
	sub, _ := fs.Sub(staticFS, "static")
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(sub))))
	return mux
}
