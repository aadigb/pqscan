package disclose

import (
	"strings"
	"testing"
	"testing/fstest"
)

func TestDropsClaimWithoutURL(t *testing.T) {
	fsys := fstest.MapFS{
		"disclosures.json": &fstest.MapFile{Data: []byte(`{
			"checked":"2026-12-05",
			"context":[{"text":"context","url":"https://example.com/n","source_type":"standards guidance","checked":"2026-12-05"}],
			"orgs":[{"hosts":["chase.com"],"name":"Chase","claims":[
				{"text":"no link","source_type":"press release","checked":"2026-12-05"},
				{"text":"has link","url":"https://example.com/a","source_type":"SEC 10-K/annual report","checked":"2026-12-05"}
			]}]
		}`)},
	}
	f, err := Load(fsys, "disclosures.json")
	if err != nil {
		t.Fatal(err)
	}
	page, ok := f.For("www.chase.com")
	if !ok || len(page.Claims) != 1 || !strings.Contains(page.Claims[0].URL, "https://") {
		t.Fatalf("%+v", page)
	}
	if len(page.Context) != 1 {
		t.Fatal(page.Context)
	}
}
