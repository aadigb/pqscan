package tranco

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	in := "1,google.com\n2,cloudflare.com\n# comment\n\n3,Example.COM\nnot,a,rank\n"
	got, err := Parse(strings.NewReader(in), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0] != "google.com" || got[2] != "example.com" {
		t.Fatalf("%v", got)
	}
	got, err = Parse(strings.NewReader(in), 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("%v", got)
	}
}
