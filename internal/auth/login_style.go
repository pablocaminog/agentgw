package auth

import (
	_ "embed"
	"net/http"
)

//go:embed login.css
var loginStyle []byte

func loginCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(loginStyle)
}
