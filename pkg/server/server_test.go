package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aadigb/pqscan/pkg/probe"
)

func TestHomeBlocksPrivateAndExplainsInPlainWords(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("leaderboard.json", `{
	  "scanned_at": "2026-11-30T12:00:00Z",
	  "targets": 1, "completed": 1, "failed": 0, "quantum_safe": 0,
	  "categories": [{"id":"banks","name":"Banks","targets":1,"completed":1,"failed":0,"quantum_safe":0,"pct":0,"pct_known":true}],
	  "results": [{"host":"chase.com","name":"JPMorgan Chase","short":"Chase","category":"banks","status":"ok","quantum_safe":false,"grade":"D","verdict":"Quantum-safe encryption: NO","browser":{"ok":true,"tls_version":"TLS 1.3","group":"X25519","group_pq":false}}]
	}`)
	write("targets.json", `[{"host":"chase.com","name":"JPMorgan Chase","short":"Chase","category":"banks","x":"Chase","news":"JPMorgan Chase"}]`)
	write("history.json", `{"hosts":{"chase.com":{"checks":[{"date":"2026-11-30","status":"ok","quantum_safe":false,"grade":"D"}]}}}`)

	dialed := false
	s, err := New(Config{
		DataDir: dir,
		Checker: &probe.Checker{Dial: func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("should not dial")
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "quantum-safe") || !strings.Contains(rec.Body.String(), "chase.com") {
		t.Fatalf("home %d", rec.Code)
	}
	home := rec.Body.String()
	if strings.Contains(home, "Still classical") || strings.Contains(home, "Already hybrid") {
		t.Fatal("card wall is still on the home page")
	}
	if !strings.Contains(home, "Banks 0/1") || !strings.Contains(home, ">NO<") || !strings.Contains(home, "/static/board.js") {
		t.Fatal("compact list missing")
	}
	if !strings.Contains(home, "What does 'not quantum safe' mean?") || !strings.Contains(home, "When we say a site isn't quantum safe") {
		t.Fatal("missing the not-quantum-safe explanation")
	}
	if strings.Contains(home, "PQC Toolbox") || strings.Contains(home, `href="/compare"`) {
		t.Fatal("competitor comparison is still on the home page")
	}
	if !strings.Contains(home, "https://www.isitquantumsafe.com") {
		t.Fatal("default canonical is not www")
	}

	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/check?host=127.0.0.1", nil))
	if rec.Code != 400 {
		t.Fatalf("loopback %d %s", rec.Code, rec.Body.String())
	}
	if dialed {
		t.Fatal("private target was dialed")
	}

	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/explain", strings.NewReader(`{"host":"chase.com"}`)))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("explain route still mounted: %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/check/chase.com", nil))
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, "Chase is not one of them") || !strings.Contains(body, "Estimate, not a fact") {
		t.Fatalf("result page %d missing comparison", rec.Code)
	}
	if !strings.Contains(body, "Tell them to fix it") {
		t.Fatal("missing nag")
	}
	if strings.Contains(body, "data-explain") || strings.Contains(body, "SURPLUS_API_KEY") {
		t.Fatal("explain UI still on the result page")
	}
	if !strings.Contains(body, `href="/learn"`) {
		t.Fatal("result page missing the explainer")
	}
	if !strings.Contains(body, "https://www.isitquantumsafe.com/badge/chase.com.svg") {
		t.Fatal("badge embed snippet is not on the default origin")
	}
	if !strings.Contains(body, "How we tested") || !strings.Contains(body, "github.com/aadigb/pqscan/issues/new") {
		t.Fatal("missing testing note or correction link")
	}
	if strings.Contains(body, "could read it") {
		t.Fatal("overclaim still on the page")
	}
	if !strings.Contains(body, "decrypted later if a large enough quantum computer is ever built") {
		t.Fatal("softened sentence missing")
	}
	if !strings.Contains(body, "First scanned") {
		t.Fatal("missing history line")
	}
	if dialed {
		t.Fatal("leaderboard permalink dialed")
	}

	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/badge/chase.com.svg", nil))
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("badge %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	if !strings.Contains(rec.Body.String(), ">NO<") || !strings.Contains(rec.Body.String(), "chase.com") {
		t.Fatal(rec.Body.String())
	}
	if dialed {
		t.Fatal("badge dialed a leaderboard host")
	}

	rec = httptest.NewRecorder()
	var bulk strings.Builder
	for i := 0; i < 21; i++ {
		fmt.Fprintf(&bulk, "h%d.example\n", i)
	}
	req := httptest.NewRequest(http.MethodPost, "/list", strings.NewReader("hosts="+url.QueryEscape(bulk.String())))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), "20 hostnames") {
		t.Fatal("bulk cap missing")
	}
	if dialed {
		t.Fatal("oversized list dialed")
	}
	_ = time.Second
}

func TestPublicURLFeedsCanonicalPages(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "targets.json"), []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}
	const origin = "https://preview.example"
	s, err := New(Config{DataDir: dir, PublicURL: origin})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://evil.example/learn", nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("learn %d", rec.Code)
	}
	for _, want := range []string{
		origin + "/learn",
		origin + "/og/learn.png",
		"Shor",
		"harvest-now-decrypt-later",
		"NIST IR 8547",
		"CNSA 2.0",
		"Is my bank hacked?",
		"Does this test my computer?",
		"evil.example",
	} {
		if want == "evil.example" {
			if strings.Contains(body, want) {
				t.Fatal("canonical used the request host")
			}
			continue
		}
		if !strings.Contains(body, want) {
			t.Fatalf("learn missing %q", want)
		}
	}

	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/compare", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("compare still public: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/learn", nil))
	if !strings.Contains(rec.Body.String(), "What does 'not quantum safe' mean?") {
		t.Fatal("learn page missing the not-quantum-safe explanation")
	}

	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), origin+"/learn") || strings.Contains(rec.Body.String(), "/compare") {
		t.Fatalf("sitemap %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/robots.txt", nil))
	if !strings.Contains(rec.Body.String(), "Sitemap: "+origin+"/sitemap.xml") {
		t.Fatal(rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	home := rec.Body.String()
	if !strings.Contains(home, "Why it matters") || !strings.Contains(home, "Is it") || !strings.Contains(home, origin+"/og/home.png") {
		t.Fatal("home missing the brand, the strip, or the public OG url")
	}
}

func TestDisclosuresStayOffTheScore(t *testing.T) {
	s, err := New(Config{DataDir: "../../data"})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/site/chase.com", nil))
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, "What they've told us") || !strings.Contains(body, "corp-10k-2025.pdf") {
		t.Fatalf("chase disclosure %d", rec.Code)
	}
	if !strings.Contains(body, "Self-reported. Not part of the scan.") {
		t.Fatal("missing the label")
	}
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/site/wellsfargo.com", nil))
	if !strings.Contains(rec.Body.String(), "No public post-quantum plan found (as of 5 Dec 2026).") {
		t.Fatal("wells missing the not-found line")
	}
}

func TestRateLimitPerIP(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "targets.json"), []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}
	dials := 0
	s, err := New(Config{DataDir: dir, Checker: &probe.Checker{
		Resolver: ipStub{net.ParseIP("8.8.8.8")},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			dials++
			return nil, errors.New("stop")
		},
		Timeout: time.Second,
	}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/check?host=example.com&fresh=1", nil))
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("limited too early at %d", i)
		}
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/check?host=example.com&fresh=1", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("9th code %d", rec.Code)
	}
	if dials == 0 {
		t.Fatal("never dialed")
	}
}

type ipStub struct{ ip net.IP }

func (s ipStub) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: s.ip}}, nil
}
