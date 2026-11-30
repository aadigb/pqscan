package server

import (
	"context"
	"encoding/json"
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

	"github.com/aadigb/pqscan/internal/explain"
	"github.com/aadigb/pqscan/internal/probe"
)

func TestHomeBlocksPrivateAndLeavesExplainOff(t *testing.T) {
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
	if !strings.Contains(rec.Body.String(), `class="w0"`) || !strings.Contains(rec.Body.String(), "Still classical") {
		t.Fatal("bar class or renamed wall missing")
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
	req := httptest.NewRequest(http.MethodPost, "/api/explain", strings.NewReader(`{"host":"chase.com"}`))
	req.Header.Set("Content-Type", "application/json")
	s.ServeHTTP(rec, req)
	var ex explain.Result
	if err := json.Unmarshal(rec.Body.Bytes(), &ex); err != nil {
		t.Fatal(err, rec.Body.String())
	}
	if ex.Available || ex.Text != "" || !strings.Contains(ex.Note, "off") {
		t.Fatalf("%+v", ex)
	}

	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/check/chase.com", nil))
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, "Chase is not one of them") || !strings.Contains(body, "Estimate, not a fact") {
		t.Fatalf("result page %d missing comparison", rec.Code)
	}
	if !strings.Contains(body, "Nag your bank") {
		t.Fatal("missing nag")
	}
	if strings.Contains(body, "data-explain") {
		t.Fatal("explain button rendered without a key")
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
	req = httptest.NewRequest(http.MethodPost, "/list", strings.NewReader("hosts="+url.QueryEscape(bulk.String())))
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
