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
	mountUI(mux, "analytics", "index.html")
}

// MountConfigPortal publishes only the static reader. Its data is always
// fetched through the independently authenticated GET /admin/v1/config.
func MountConfigPortal(mux *http.ServeMux) { mountUI(mux, "config", "config.html") }

func mountUI(mux *http.ServeMux, name, index string) {
	base := "/admin/" + name + "/"
	for file, mime := range map[string]string{index: "text/html", name + ".js": "text/javascript", name + ".css": "text/css"} {
		b, err := assets.ReadFile("web/" + file)
		if err != nil {
			panic(err)
		}
		route := base + file
		if file == index {
			route = base + "{$}"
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
