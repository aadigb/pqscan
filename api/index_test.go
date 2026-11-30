package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHandlerServesEmbeddedRoutes(t *testing.T) {
	cases := []struct {
		path   string
		substr string
	}{
		{path: "/", substr: "Why it matters"},
		{path: "/learn", substr: "harvest-now-decrypt-later"},
		{path: "/compare", substr: "PQC Toolbox"},
		{path: "/check/cloudflare.com", substr: "cloudflare.com"},
		{path: "/list", substr: "Check a list"},
		{path: "/changes", substr: "Changed this week"},
		{path: "/static/style.css", substr: "body"},
		{path: "/badge/chase.com.svg", substr: "<svg"},
		{path: "/og/leaderboard.png", substr: "\x89PNG"},
		{path: "/og/learn.png", substr: "\x89PNG"},
		{path: "/sitemap.xml", substr: "/learn"},
		{path: "/robots.txt", substr: "Sitemap:"},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, tc.path, nil).WithContext(ctx)
			Handler(rec, req)
			if rec.Code != http.StatusOK {
				body := rec.Body.String()
				if len(body) > 300 {
					body = body[:300]
				}
				t.Fatalf("status %d body %s", rec.Code, body)
			}
			if !strings.Contains(rec.Body.String(), tc.substr) {
				t.Fatalf("body missing %q", tc.substr)
			}
		})
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/badge/chase.com.svg", nil)
	Handler(rec, req)
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "image/svg+xml") {
		t.Fatalf("badge content-type %s", ct)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/og/leaderboard.png", nil)
	Handler(rec, req)
	if ct := rec.Header().Get("Content-Type"); ct != "image/png" {
		t.Fatalf("og content-type %s", ct)
	}
}
