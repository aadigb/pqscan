package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/aadigb/pqscan/internal/safety"
)

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pq.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"pq.example"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func serve(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				_ = tc.Handshake()
				_, _ = io.Copy(io.Discard, tc)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func localChecker() *Checker {
	d := &net.Dialer{}
	return &Checker{Dial: d.DialContext, Timeout: 5 * time.Second}
}

func TestLocalHybridNegotiated(t *testing.T) {
	addr := serve(t, &tls.Config{
		Certificates:     []tls.Certificate{testCert(t)},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
	})
	res := localChecker().CheckAddr(context.Background(), "pq.example", addr)
	if res.Status != StatusOK {
		t.Fatal(res.Error)
	}
	if !res.Browser.GroupPQ || res.Browser.Group != "X25519MLKEM768" {
		t.Fatalf("browser group %s pq=%v", res.Browser.Group, res.Browser.GroupPQ)
	}
	if !res.PQOnly.OK || !res.PQOnly.GroupPQ {
		t.Fatalf("pq-only %+v", res.PQOnly)
	}
	if res.Legacy10 != LegacyRejected || res.Legacy11 != LegacyRejected {
		t.Fatalf("legacy %s %s", res.Legacy10, res.Legacy11)
	}
	if res.CertSignature == "" {
		t.Fatal("missing cert signature")
	}
	if len(res.GroupsAccepted) != 1 || res.GroupsAccepted[0] != "X25519MLKEM768" {
		t.Fatalf("groups accepted alone: %v", res.GroupsAccepted)
	}
	if res.KeyShareNote == "" || !strings.Contains(res.KeyShareNote, "X25519") {
		t.Fatalf("key share note: %q", res.KeyShareNote)
	}
}

func TestLocalClassicalOnly(t *testing.T) {
	addr := serve(t, &tls.Config{
		Certificates:     []tls.Certificate{testCert(t)},
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
	})
	res := localChecker().CheckAddr(context.Background(), "pq.example", addr)
	if res.Status != StatusOK {
		t.Fatal(res.Error)
	}
	if res.Browser.GroupPQ {
		t.Fatalf("classical server looked quantum-safe: %+v", res.Browser)
	}
	if res.PQOnly.OK {
		t.Fatalf("pq-only should fail, got %+v", res.PQOnly)
	}
	if res.Browser.TLSVersion != "TLS 1.3" && res.Browser.TLSVersion != "TLS 1.2" {
		t.Fatalf("version %s", res.Browser.TLSVersion)
	}
	if len(res.GroupsAccepted) != 0 {
		t.Fatalf("classical server accepted a hybrid alone: %v", res.GroupsAccepted)
	}
}

func TestLocalLegacyAccepted(t *testing.T) {
	addr := serve(t, &tls.Config{
		Certificates:     []tls.Certificate{testCert(t)},
		MinVersion:       tls.VersionTLS10,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384},
	})
	res := localChecker().CheckAddr(context.Background(), "pq.example", addr)
	if res.Status != StatusOK {
		t.Fatal(res.Error)
	}
	if res.Legacy10 != LegacyAccepted || res.Legacy11 != LegacyAccepted {
		t.Fatalf("legacy %s %s", res.Legacy10, res.Legacy11)
	}
	if !res.Browser.GroupPQ {
		t.Fatalf("browser group %s", res.Browser.Group)
	}
}

type stubRes struct{ ips []net.IP }

func (s stubRes) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	var out []net.IPAddr
	for _, ip := range s.ips {
		out = append(out, net.IPAddr{IP: ip})
	}
	return out, nil
}

func TestBlocksULAAndLinkLocalBeforeDial(t *testing.T) {
	for _, ip := range []string{"fc00::1", "fd12:3456::1", "fe80::1", "169.254.169.254", "::ffff:127.0.0.1"} {
		dialed := false
		c := &Checker{
			Resolver: stubRes{ips: []net.IP{net.ParseIP(ip)}},
			Dial: func(context.Context, string, string) (net.Conn, error) {
				dialed = true
				return nil, errors.New("should not dial")
			},
		}
		res := c.Check(context.Background(), "evil.example")
		if res.Status != StatusBlocked {
			t.Fatalf("%s: %s %s", ip, res.Status, res.Error)
		}
		if dialed {
			t.Fatalf("dialed %s", ip)
		}
	}
}

func TestHandshakeRespectsTimeout(t *testing.T) {
	c := &Checker{
		Resolver: stubRes{ips: []net.IP{net.ParseIP("8.8.8.8")}},
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
		Timeout: 200 * time.Millisecond,
	}
	start := time.Now()
	res := c.Check(context.Background(), "example.com")
	if time.Since(start) > 3*time.Second {
		t.Fatal("timeout did not fire")
	}
	if res.Status != StatusError {
		t.Fatalf("%s %s", res.Status, res.Error)
	}
}

func TestBlocksPrivateBeforeDial(t *testing.T) {
	var dialed bool
	c := &Checker{
		Resolver: stubRes{ips: []net.IP{net.ParseIP("10.1.2.3")}},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("should not dial")
		},
	}
	res := c.Check(context.Background(), "evil.example")
	if res.Status != StatusBlocked {
		t.Fatalf("%s %s", res.Status, res.Error)
	}
	if dialed {
		t.Fatal("dialed a private address")
	}
	if _, err := safety.Normalize("127.0.0.1"); err == nil {
		t.Fatal("ip literal")
	}
}

func TestPinsTheResolvedAddress(t *testing.T) {
	var got []string
	c := &Checker{
		Resolver: stubRes{ips: []net.IP{net.ParseIP("8.8.8.8")}},
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			got = append(got, addr)
			return nil, errors.New("stop")
		},
		Timeout: time.Second,
	}
	res := c.Check(context.Background(), "example.com")
	if res.Status != StatusError {
		t.Fatal(res.Status)
	}
	if len(got) == 0 || got[0] != "8.8.8.8:443" {
		t.Fatalf("dialed %v", got)
	}
}

func TestRetryClassical(t *testing.T) {
	if !retryClassical(io.EOF) {
		t.Fatal("eof should retry")
	}
	if retryClassical(nil) || retryClassical(context.DeadlineExceeded) {
		t.Fatal("nil and deadline should not retry")
	}
}

func TestDialPublicRefusesLoopback(t *testing.T) {
	_, err := (&Checker{}).dialPublic(context.Background(), "tcp", "127.0.0.1:443")
	if err == nil {
		t.Fatal("dialed loopback")
	}
}
