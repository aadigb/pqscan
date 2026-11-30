package news

import (
	"os"
	"strings"
	"testing"
)

func TestParseRSS(t *testing.T) {
	f, err := os.Open("testdata/google.xml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	arts, err := ParseRSS(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(arts) != 2 {
		t.Fatalf("got %d articles", len(arts))
	}
	if arts[0].Source != "The New York Times" {
		t.Fatal(arts[0].Source)
	}
	if strings.Contains(arts[0].Title, "New York Times") {
		t.Fatalf("source suffix not stripped: %s", arts[0].Title)
	}
	if arts[0].Published.Format("2006-01-02") != "2026-11-19" {
		t.Fatal(arts[0].Published)
	}
	if !Relevant(arts[0].Title) {
		t.Fatal("hack story should be relevant")
	}
	if Relevant(arts[1].Title) {
		t.Fatal("earnings story should not be relevant")
	}
	kept := clean(arts, true)
	if len(kept) != 1 || !strings.Contains(kept[0].Title, "Hack") && !strings.Contains(kept[0].Title, "Exposed") {
		t.Fatalf("filter: %+v", kept)
	}
}

func TestParseGDELT(t *testing.T) {
	f, err := os.Open("testdata/gdelt.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	arts, err := ParseGDELT(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(arts) != 1 {
		t.Fatalf("%d", len(arts))
	}
	if arts[0].Source != "example.com" || arts[0].Published.Format("2006-01-02") != "2026-11-29" {
		t.Fatalf("%+v", arts[0])
	}
	if !strings.Contains(arts[0].Title, "ML-KEM") {
		t.Fatal(arts[0].Title)
	}
}

func TestCompanyQuery(t *testing.T) {
	q := CompanyQuery(`JPMorgan Chase`)
	if !strings.Contains(q, `"JPMorgan Chase"`) || !strings.Contains(q, "security OR breach") {
		t.Fatal(q)
	}
}
