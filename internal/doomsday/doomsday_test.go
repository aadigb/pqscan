package doomsday

import (
	"strings"
	"testing"
)

func TestNonPQUsesCitedRange(t *testing.T) {
	c := For(false, "X25519", "SHA256-RSA")
	if c.Protected {
		t.Fatal("protected")
	}
	if !strings.Contains(c.Headline, "2035") || !strings.Contains(c.Headline, "2040") {
		t.Fatal(c.Headline)
	}
	if !strings.Contains(c.Note, "Estimate") {
		t.Fatal(c.Note)
	}
	if !strings.Contains(c.How, "28%") || !strings.Contains(c.How, "51%") || !strings.Contains(c.How, "49%") {
		t.Fatal("missing survey figures")
	}
	if !strings.Contains(c.How, "RSA-2048") || !strings.Contains(c.How, "X25519") {
		t.Fatal("missing scope")
	}
	if !strings.Contains(c.How, "deprecated after 2030") || !strings.Contains(c.How, "31 December 2030") || !strings.Contains(c.How, "31 December 2031") {
		t.Fatal("missing policy dates")
	}
	want := map[string]bool{GRIReportURL: false, NISTIRURL: false, NSACNSAURL: false}
	for _, l := range c.Links {
		if _, ok := want[l.URL]; ok {
			want[l.URL] = true
		}
	}
	for u, ok := range want {
		if !ok {
			t.Errorf("missing link %s", u)
		}
	}
	if WindowStart != 2035 || WindowEnd != 2040 {
		t.Fatal("window constants drifted")
	}
}

func TestPQDoesNotInventAYear(t *testing.T) {
	c := For(true, "X25519MLKEM768", "ECDSA-SHA256")
	if !c.Protected {
		t.Fatal("expected protected")
	}
	if strings.Contains(c.Headline, "2035") || strings.Contains(c.Detail, "2040") {
		t.Fatalf("pq clock should not give a readable-by year: %#v", c)
	}
	if !strings.Contains(c.Headline, "harvest-now-decrypt-later") {
		t.Fatal(c.Headline)
	}
	if !strings.Contains(c.Detail, "X25519MLKEM768") {
		t.Fatal(c.Detail)
	}
}
