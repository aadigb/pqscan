package grade

import (
	"strings"
	"testing"

	"github.com/aadigb/pqscan/internal/probe"
)

func okResult() probe.Result {
	return probe.Result{
		Host:   "example.com",
		Status: probe.StatusOK,
		IP:     "1.2.3.4",
		Browser: probe.Outcome{
			OK: true, TLSVersion: "TLS 1.3", Group: "X25519", GroupPQ: false, Cipher: "TLS_AES_128_GCM_SHA256",
		},
		PQOnly:        probe.Outcome{Error: "handshake failed"},
		Legacy10:      probe.LegacyRejected,
		Legacy11:      probe.LegacyRejected,
		CertSignature: "SHA256-RSA",
	}
}

func TestClassicalTLS13IsD(t *testing.T) {
	r := Apply(okResult())
	if r.Grade != "D" || r.QuantumSafe || !strings.Contains(r.Verdict, "NO") {
		t.Fatalf("%s %v %s", r.Grade, r.QuantumSafe, r.Verdict)
	}
	if !strings.Contains(r.Plain, "decrypted later if a large enough quantum computer is ever built") {
		t.Fatal(r.Plain)
	}
	if strings.Contains(r.Plain, "could read it") {
		t.Fatal(r.Plain)
	}
	if !strings.Contains(r.Plain, "classical") {
		t.Fatal("cert note missing")
	}
	if !strings.Contains(r.Scope, "1.2.3.4") {
		t.Fatal(r.Scope)
	}
}

func TestBrowserPQIsA(t *testing.T) {
	r := okResult()
	r.Browser.Group = "X25519MLKEM768"
	r.Browser.GroupPQ = true
	r = Apply(r)
	if r.Grade != "A" || !r.QuantumSafe || !strings.Contains(r.Verdict, "YES") {
		t.Fatalf("%s %v %s", r.Grade, r.QuantumSafe, r.Verdict)
	}
	if strings.Contains(r.Plain, "decrypted later") {
		t.Fatal("yes result should not use the later-decryption sentence")
	}
}

func TestLegacyDropsToB(t *testing.T) {
	r := okResult()
	r.Browser.Group = "X25519MLKEM768"
	r.Browser.GroupPQ = true
	r.Legacy10 = probe.LegacyAccepted
	r = Apply(r)
	if r.Grade != "B" || !r.QuantumSafe {
		t.Fatalf("%s %v", r.Grade, r.QuantumSafe)
	}
	if !strings.Contains(r.Plain, "TLS 1.0") {
		t.Fatal(r.Plain)
	}
}

func TestPQOnlyButBrowserClassicalIsC(t *testing.T) {
	r := okResult()
	r.PQOnly = probe.Outcome{OK: true, TLSVersion: "TLS 1.3", Group: "SecP256r1MLKEM768", GroupPQ: true}
	r = Apply(r)
	if r.Grade != "C" || r.QuantumSafe {
		t.Fatalf("%s %v", r.Grade, r.QuantumSafe)
	}
	if !strings.Contains(r.Plain, "SecP256r1MLKEM768") || !strings.Contains(r.Plain, "X25519") {
		t.Fatal(r.Plain)
	}
}

func TestTLS12IsF(t *testing.T) {
	r := okResult()
	r.Browser.TLSVersion = "TLS 1.2"
	r.Browser.Group = "P-256"
	r = Apply(r)
	if r.Grade != "F" {
		t.Fatal(r.Grade)
	}
}

func TestErrorIsNotGraded(t *testing.T) {
	r := Apply(probe.Result{Status: probe.StatusError, Error: "timed out"})
	if r.Grade != "" || r.QuantumSafe || r.Verdict != "" {
		t.Fatalf("graded a failure: %+v", r)
	}
}

func TestPQCertNote(t *testing.T) {
	r := okResult()
	r.CertSignature = "ML-DSA-65"
	r = Apply(r)
	if !strings.Contains(r.Plain, "post-quantum") {
		t.Fatal(r.Plain)
	}
}
