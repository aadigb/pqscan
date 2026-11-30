package main

import (
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/aadigb/pqscan/internal/server"
)

func main() {
	port := env("PORT", "8080")
	if !strings.Contains(port, ":") {
		port = ":" + port
	}
	s, err := server.New(server.Config{
		DataDir:      env("DATA_DIR", "data"),
		PublicURL:    strings.TrimRight(os.Getenv("PUBLIC_URL"), "/"),
		TrustProxy:   os.Getenv("TRUSTED_PROXY") == "1",
		SurplusKey:   os.Getenv("SURPLUS_API_KEY"),
		SurplusModel: env("SURPLUS_MODEL", "claude-sonnet-4.6"),
		SurplusBase:  env("SURPLUS_BASE_URL", "https://api.surplusintelligence.ai/v1"),
		WarmNews:     true,
	})
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("pqscan listening on %s", port)
	log.Fatal(http.ListenAndServe(port, s))
}

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
