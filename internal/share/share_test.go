package share

import "testing"

func TestNagRequiresVerifiedHandleAndAFailure(t *testing.T) {
	text, ok := Nag("Chase", "chase.com", "https://example/check/chase.com", false)
	if !ok || text != "@Chase why isn't chase.com quantum-safe yet? https://example/check/chase.com" {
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
	if got := Blurb("chase.com", "https://x", false); got != "chase.com is NOT quantum-safe. Recorded traffic could be decrypted later if a large enough quantum computer is built. Check yours: https://x" {
		t.Fatal(got)
	}
	if got := Blurb("cloudflare.com", "https://x", true); got != "cloudflare.com is quantum-safe. Check yours: https://x" {
		t.Fatal(got)
	}
}
