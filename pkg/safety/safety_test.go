package safety

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestNormalizeRejectsLongAndNull(t *testing.T) {
	long := strings.Repeat("a", 250) + ".com"
	if len(long) < 254 {
		t.Fatal(len(long))
	}
	if _, err := Normalize(long); err == nil {
		t.Fatal("long name accepted")
	}
	if _, err := Normalize("chase.com\x00.example"); err == nil {
		t.Fatal("null accepted")
	}
	huge := strings.Repeat("a", 400)
	if _, err := Normalize(huge); err == nil {
		t.Fatal("huge paste accepted")
	}
}

func TestNormalizeRejectsInternalAndIPs(t *testing.T) {
	bad := []string{
		"",
		"localhost",
		"localhost:443",
		"127.0.0.1",
		"127.0.0.1:443",
		"http://127.0.0.1/",
		"https://10.1.2.3/admin",
		"192.168.1.1",
		"169.254.169.254",
		"[::1]",
		"http://[::1]/",
		"metadata.google.internal",
		"printer.local",
		"db.internal",
		"host.corp",
		"foo.lan",
		"bar.home.arpa",
		"singlelabel",
		"https://user:pass@chase.com/",
		"https://chase.com:8443/",
		"chase.com:22",
		"0.0.0.0",
		"::ffff:127.0.0.1",
		"not a host",
		"example.com.",
	}
	// trailing dot on a public name is allowed and stripped
	got, err := Normalize("Chase.com.")
	if err != nil || got != "chase.com" {
		t.Fatalf("chase.com. => %q %v", got, err)
	}
	got, err = Normalize("https://www.Chase.com/login?x=1#top")
	if err != nil || got != "www.chase.com" {
		t.Fatalf("pasted url => %q %v", got, err)
	}
	got, err = Normalize("HTTPS://CHASE.COM:443/")
	if err != nil || got != "chase.com" {
		t.Fatalf("port 443 url => %q %v", got, err)
	}
	if _, err = Normalize("https://chase.com:8443/"); err != ErrPort {
		t.Fatalf("bad port: %v", err)
	}
	got, err = Normalize("münchen.de")
	if err != nil || got != "xn--mnchen-3ya.de" {
		t.Fatalf("idn => %q %v", got, err)
	}
	got, err = Normalize("xn--mnchen-3ya.de.")
	if err != nil || got != "xn--mnchen-3ya.de" {
		t.Fatalf("punycode => %q %v", got, err)
	}
	got, err = Normalize("https://WWW.Chase.com")
	if err != nil || got != "www.chase.com" {
		t.Fatalf("url => %q %v", got, err)
	}
	for _, host := range bad {
		if host == "example.com." {
			continue
		}
		if _, err := Normalize(host); err == nil {
			t.Errorf("Normalize(%q) succeeded", host)
		}
	}
}

func TestIsPublic(t *testing.T) {
	denied := []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.1",
		"198.18.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.1", "240.0.0.1",
		"192.0.0.1", "::1", "fc00::1", "fd00::1", "fe80::1", "2001:db8::1",
		"::", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "255.255.255.255",
	}
	for _, s := range denied {
		if IsPublic(net.ParseIP(s)) {
			t.Errorf("IsPublic(%s) = true", s)
		}
	}
	allowed := []string{"8.8.8.8", "1.1.1.1", "9.9.9.9", "2001:4860:4860::8888"}
	for _, s := range allowed {
		if !IsPublic(net.ParseIP(s)) {
			t.Errorf("IsPublic(%s) = false", s)
		}
	}
	if IsPublic(nil) {
		t.Fatal("nil ip")
	}
}

type stubResolver struct {
	addrs []net.IP
	err   error
}

func (s stubResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	if s.err != nil {
		return nil, s.err
	}
	var out []net.IPAddr
	for _, ip := range s.addrs {
		out = append(out, net.IPAddr{IP: ip})
	}
	return out, nil
}

func TestResolveRejectsMixedAndPrivate(t *testing.T) {
	ctx := context.Background()
	_, err := Resolve(ctx, stubResolver{addrs: []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("127.0.0.1")}}, "example.com")
	if err != ErrPublicOnly {
		t.Fatalf("mixed: %v", err)
	}
	_, err = Resolve(ctx, stubResolver{addrs: []net.IP{net.ParseIP("10.0.0.5")}}, "example.com")
	if err != ErrPublicOnly {
		t.Fatalf("private: %v", err)
	}
	ips, err := Resolve(ctx, stubResolver{addrs: []net.IP{net.ParseIP("2001:4860:4860::8888"), net.ParseIP("8.8.8.8")}}, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	pin := Pin(ips)
	if pin.String() != "8.8.8.8" {
		t.Fatalf("pin = %s", pin)
	}
}

func TestResolveNotFound(t *testing.T) {
	_, err := Resolve(context.Background(), stubResolver{err: &net.DNSError{IsNotFound: true}}, "missing.example")
	if err != ErrNotFound {
		t.Fatalf("got %v", err)
	}
}
