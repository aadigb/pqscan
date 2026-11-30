package explain

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aadigb/pqscan/internal/news"
	"github.com/aadigb/pqscan/internal/probe"
)

func sample() probe.Result {
	return probe.Result{
		Host: "chase.com", Status: probe.StatusOK, QuantumSafe: false, Grade: "D",
		Verdict:  "Quantum-safe encryption: NO",
		Browser:  probe.Outcome{OK: true, TLSVersion: "TLS 1.3", Group: "X25519", GroupPQ: false},
		Legacy10: probe.LegacyRejected, Legacy11: probe.LegacyRejected,
		CertSignature: "SHA256-RSA",
	}
}

func TestPromptContainsOnlyScanFacts(t *testing.T) {
	bundle := news.Bundle{
		Kind: news.KindRelated,
		Articles: []news.Article{{
			Title: "Chase discloses a security breach", Source: "Example", Published: time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC),
		}},
	}
	system, user, err := Prompt(sample(), bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(system, "Do not reconsider") {
		t.Fatal("system prompt must forbid a new verdict")
	}
	if !strings.Contains(user, `"quantum_safe":false`) || !strings.Contains(user, `"grade":"D"`) {
		t.Fatal(user)
	}
	if !strings.Contains(user, "Chase discloses a security breach") || !strings.Contains(user, "Example") {
		t.Fatal(user)
	}
	if strings.Contains(user, "sk-") || strings.Contains(system, "api.surplusintelligence.ai") {
		t.Fatal("prompt should not carry a key or an endpoint")
	}
	if strings.Contains(user, "Decide") {
		t.Fatal(user)
	}
}

func TestOffWithoutKey(t *testing.T) {
	res, err := (Service{}).Run(context.Background(), sample(), news.Bundle{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Available || res.Text != "" {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(res.Note, "off") {
		t.Fatal(res.Note)
	}
}

func TestFakeCompleteDoesNotChangeInputs(t *testing.T) {
	var seen string
	svc := Service{
		Key: "inf_test",
		Complete: func(ctx context.Context, system, user string) (string, error) {
			seen = user
			return "The handshake used X25519. No model verdict here.", nil
		},
	}
	res, err := svc.Run(context.Background(), sample(), news.Bundle{Kind: news.KindNone})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Available || !strings.Contains(res.Text, "X25519") {
		t.Fatal(res)
	}
	if !strings.Contains(res.Note, "handshake") {
		t.Fatal(res.Note)
	}
	if !strings.Contains(seen, `"verdict":"Quantum-safe encryption: NO"`) {
		t.Fatal(seen)
	}
}
