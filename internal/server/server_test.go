package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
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
	if !strings.Contains(body, "First scanned") {
		t.Fatal("missing history line")
	}
	if dialed {
		t.Fatal("leaderboard permalink dialed")
	}
	_ = time.Second
}
