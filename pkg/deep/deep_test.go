package deep

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/aadigb/pqscan/pkg/probe"
)

func TestOverallWeighsKeyExchangeFirst(t *testing.T) {
	hybrid, hs := Overall(Input{HybridNegotiated: true, CertSeen: true, AES128: true})
	classical, cs := Overall(Input{Classical: true, TLS13: true, CertSeen: true, AES256: true})
	if hs <= cs {
		t.Fatalf("hybrid %d %s should outrank classical %d %s", hs, hybrid, cs, classical)
	}
	pq, ps := Overall(Input{HybridNegotiated: true, CertSeen: true, CertPQ: true, AES256: true})
	_, plainScore := Overall(Input{HybridNegotiated: true, CertSeen: true, AES256: true})
	if ps <= plainScore {
		t.Fatalf("a post-quantum certificate should raise the score, pq %d plain %d (%s)", ps, plainScore, pq)
	}
	if hybrid == "" || pq == "" {
		t.Fatal("missing letter")
	}
}

func TestCipherNotes(t *testing.T) {
	if CipherNote("TLS_AES_128_GCM_SHA256") == "" || CipherNote("TLS_AES_256_GCM_SHA384") == "" {
		t.Fatal("cipher notes")
	}
	if CipherNote("") != "" {
		t.Fatal("empty cipher should stay empty")
	}
}

func TestRelatedNamesStayOnTheApex(t *testing.T) {
	names := RelatedNames("chase.com", []string{"login.chase.com", "evil.example", "*.www.chase.com"}, 8)
	for _, n := range names {
		if n == "evil.example" || n == "chase.com" {
			t.Fatal(names)
		}
	}
	found := false
	for _, n := range names {
		if n == "secure.chase.com" || n == "login.chase.com" {
			found = true
		}
	}
	if !found {
		t.Fatal(names)
	}
}

func TestDescribeRSAAndECDSA(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leaf := mustCert(t, &rsaKey.PublicKey, rsaKey, x509.SHA256WithRSA)
	fact := probe.DescribeCert(leaf, "leaf")
	if fact.PublicKey != "RSA-2048" || !fact.QuantumVulnerable {
		t.Fatalf("%+v", fact)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec := mustCert(t, &ecKey.PublicKey, ecKey, x509.ECDSAWithSHA256)
	ecFact := probe.DescribeCert(ec, "leaf")
	if ecFact.PublicKey != "ECDSA P-256" || !ecFact.QuantumVulnerable {
		t.Fatalf("%+v", ecFact)
	}
}

func TestParseDSAlgorithm(t *testing.T) {
	// Header + no question + one DS answer with a compressed name.
	msg := []byte{
		0, 1, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0,
		0xc0, 0x0c, 0, 43, 0, 1, 0, 0, 0, 60, 0, 5,
		0, 1, 8, 2, 0xaa,
	}
	alg, ok, err := parseAlgo(msg, 43)
	if err != nil || !ok || alg != 8 {
		t.Fatalf("alg %d ok %v err %v", alg, ok, err)
	}
	if dnssecName(8) != "RSASHA256" || dnssecName(13) != "ECDSAP256SHA256" {
		t.Fatal(dnssecName(8), dnssecName(13))
	}
}

func mustCert(t *testing.T, pub, priv any, sig x509.SignatureAlgorithm) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		Subject:            pkix.Name{CommonName: "example.com"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(24 * time.Hour),
		SignatureAlgorithm: sig,
		DNSNames:           []string{"example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
