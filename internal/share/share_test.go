package share

import (
	"strings"
	"testing"
)

func TestNagRequiresVerifiedHandleAndAFailure(t *testing.T) {
	text, ok := Nag("Chase", "chase.com", "https://example/check/chase.com", false)
	if !ok || text != "@Chase why isn't chase.com quantum-safe yet? https://example/check/chase.com" || len(text) > 280 {
		t.Fatal(text, ok)
	}
	if _, ok := Nag("", "chase.com", "https://example/check/chase.com", false); ok {
		t.Fatal("empty handle")
	}
	if _, ok := Nag("Chase", "chase.com", "https://example/check/chase.com", true); ok {
		t.Fatal("already safe")
	}
	if _, ok := Nag("not a handle", "chase.com", "https://example/check/chase.com", false); ok {
		t.Fatal("bad handle")
	}
	if _, ok := Nag("@Chase", "chase.com", "https://example/check/chase.com", false); !ok {
		t.Fatal("at-prefix should be accepted")
	}
}

func TestBlurb(t *testing.T) {
	if got := Blurb("chase.com", "https://x", false); got != "chase.com is NOT quantum-safe. Classical key exchange on this edge. https://x" || len(got) > 280 {
		t.Fatal(got)
	}
	if got := Blurb("cloudflare.com", "https://x", true); got != "cloudflare.com IS quantum-safe. Hybrid key exchange on this edge. https://x" || len(got) > 280 {
		t.Fatal(got)
	}
	long := Blurb(strings.Repeat("a", 240)+".com", "https://example.test/check/"+strings.Repeat("a", 240)+".com", false)
	if len(long) > 280 || !strings.Contains(long, "https://example.test/") {
		t.Fatalf("len %d %q", len(long), long)
	}
}
