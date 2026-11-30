package probe

import (
	"context"
	"testing"
	"time"
)

func TestLiveCloudflareIsQuantumSafe(t *testing.T) {
	if testing.Short() {
		t.Skip("network")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	res := NewChecker().Check(ctx, "cloudflare.com")
	if res.Status != StatusOK {
		t.Fatalf("status %s: %s", res.Status, res.Error)
	}
	if !res.Browser.GroupPQ {
		t.Fatalf("cloudflare.com did not negotiate a hybrid group: %s %s", res.Browser.TLSVersion, res.Browser.Group)
	}
	t.Logf("cloudflare.com %s %s", res.Browser.TLSVersion, res.Browser.Group)
}

func TestLiveBadSSLIsNotQuantumSafe(t *testing.T) {
	if testing.Short() {
		t.Skip("network")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	// tls-v1-2.badssl.com speaks only TLS 1.2. A hybrid ClientHello is large
	// enough that this host drops it (EOF). The probe then retries without
	// the hybrid, which is what a browser does, and the result is classical.
	res := NewChecker().Check(ctx, "tls-v1-2.badssl.com")
	if res.Status != StatusOK {
		t.Fatalf("status %s: %s", res.Status, res.Error)
	}
	if res.Browser.GroupPQ {
		t.Fatalf("tls-v1-2.badssl.com looked quantum-safe: %+v", res.Browser)
	}
	if res.Browser.TLSVersion == "TLS 1.3" {
		t.Fatalf("expected a TLS 1.2-only host, got %s %s", res.Browser.TLSVersion, res.Browser.Group)
	}
	t.Logf("tls-v1-2.badssl.com %s %s fallback=%v", res.Browser.TLSVersion, res.Browser.Group, res.BrowserFallback)
}
