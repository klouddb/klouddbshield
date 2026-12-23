// Package pprofx starts net/http/pprof on a optional listen address (dev / soak tests).
package pprofx

import (
	"fmt"
	"log"
	"net/http"
	_ "net/http/pprof" // registers DefaultServeMux handlers
	"strings"
)

// Start serves pprof on addr in the background (e.g. 127.0.0.1:6060). Idempotent per process.
func Start(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	go func() {
		log.Printf("pprof: listening on http://%s/debug/pprof/", addr)
		if err := http.ListenAndServe(addr, nil); err != nil {
			log.Printf("pprof: server stopped: %v", err)
		}
	}()
	fmt.Printf("> pprof enabled: http://%s/debug/pprof/\n", addr)
	return nil
}
