// Command fixtures serves local acceptance upstreams on a private test network.
package main

import (
	"github.com/pablocaminog/agentgw/internal/verify"
	"log"
	"net/http"
	"time"
)

func main() {
	mux := http.NewServeMux()
	mux.Handle("/v1/", verify.MockLLM())
	mux.Handle("/mcp", verify.MockMCP())
	s := http.Server{Addr: ":8090", Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(s.ListenAndServe())
}
