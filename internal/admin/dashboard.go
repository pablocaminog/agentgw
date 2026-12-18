package admin

import (
	"embed"
	"net/http"
)

//go:embed web/*
var assets embed.FS

// MountDashboard exposes only the sign-in shell and its fixed assets. No state
// is embedded in the HTML; all queries use the normal admin-scope middleware.
func MountDashboard(mux *http.ServeMux) {
	for file, mime := range map[string]string{"index.html": "text/html", "analytics.js": "text/javascript", "analytics.css": "text/css"} {
		b, err := assets.ReadFile("web/" + file)
		if err != nil {
			panic(err)
		}
		route := "/admin/analytics/" + file
		if file == "index.html" {
			route = "/admin/analytics/{$}"
		}
		mux.HandleFunc("GET "+route, func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Content-Type", mime+"; charset=utf-8")
			h.Set("Cache-Control", "no-store")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
			w.Write(b)
		})
	}
}
