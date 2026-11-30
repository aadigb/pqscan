// Package handler is the Vercel Go function. Every path is rewritten here.
// Local development stays `go run ./cmd/pqscan`, which listens on PORT.
package handler

import (
	"context"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/aadigb/pqscan/data"
	"github.com/aadigb/pqscan/internal/probe"
	"github.com/aadigb/pqscan/internal/server"
)

// requestBudget is the most time one invocation will spend. It sits under
// maxDuration in vercel.json so a slow handshake is cut off by us first.
const requestBudget = 20 * time.Second

var (
	once sync.Once
	srv  *server.Server
	err  error
)

// Handler is the Vercel entrypoint.
func Handler(w http.ResponseWriter, r *http.Request) {
	s, bootErr := instance()
	if bootErr != nil {
		http.Error(w, "pqscan failed to start", http.StatusInternalServerError)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestBudget)
	defer cancel()
	s.ServeHTTP(w, r.WithContext(ctx))
}

func instance() (*server.Server, error) {
	once.Do(func() {
		checker := probe.NewChecker()
		// Four parallel handshakes share this budget, then the short
		// follow-up probes use whatever is left. News is capped inside
		// the request budget as well.
		checker.Timeout = 8 * time.Second
		trust := os.Getenv("TRUSTED_PROXY") == "1" || os.Getenv("VERCEL") == "1"
		srv, err = server.New(server.Config{
			DataFS:       data.Files,
			PublicURL:    strings.TrimRight(os.Getenv("PUBLIC_URL"), "/"),
			TrustProxy:   trust,
			SurplusKey:   os.Getenv("SURPLUS_API_KEY"),
			SurplusModel: env("SURPLUS_MODEL", "claude-sonnet-4.6"),
			SurplusBase:  env("SURPLUS_BASE_URL", "https://api.surplusintelligence.ai/v1"),
			// A background warmer does not survive between invocations,
			// and a cold start must not fan out a hundred feed fetches.
			WarmNews: false,
			Checker:  checker,
		})
	})
	return srv, err
}

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
