package main

import (
	"encoding/json"
	"github.com/pablocaminog/agentgw/internal/config"
	"log"
	"os"
)

func main() {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(config.Schema()); err != nil {
		log.Fatal(err)
	}
}
