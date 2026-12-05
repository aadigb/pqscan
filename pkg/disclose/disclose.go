// Package disclose is what an organization has said in public.
// A claim without a source URL is dropped. The scan score does not use this.
package disclose

import (
	"encoding/json"
	"io/fs"
	"strings"

	"github.com/aadigb/pqscan/pkg/sites"
)

// Claim is one sourced sentence.
type Claim struct {
	Text       string `json:"text"`
	URL        string `json:"url"`
	SourceType string `json:"source_type"`
	Checked    string `json:"checked"`
}

// Org is one organization on the curated list.
type Org struct {
	Hosts  []string `json:"hosts"`
	Name   string   `json:"name"`
	Claims []Claim  `json:"claims"`
	None   string   `json:"none,omitempty"`
}

// File is data/disclosures.json.
type File struct {
	Checked string  `json:"checked"`
	Context []Claim `json:"context"`
	Orgs    []Org   `json:"orgs"`
}

// Page is what a result page may show. Context is not a measurement of the org.
type Page struct {
	Name    string
	Claims  []Claim
	None    string
	Context []Claim
	Checked string
}

// Load reads the file and drops any claim that has no http(s) URL.
func Load(fsys fs.FS, name string) (File, error) {
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		return File{}, err
	}
	var f File
	if err := json.Unmarshal(b, &f); err != nil {
		return File{}, err
	}
	f.Context = keep(f.Context)
	for i := range f.Orgs {
		f.Orgs[i].Claims = keep(f.Orgs[i].Claims)
	}
	return f, nil
}

func keep(in []Claim) []Claim {
	var out []Claim
	for _, c := range in {
		u := strings.TrimSpace(c.URL)
		if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			continue
		}
		if strings.TrimSpace(c.Text) == "" {
			continue
		}
		c.URL = u
		out = append(out, c)
	}
	return out
}

// For returns the org whose hosts include this name, plus the context block.
func (f File) For(host string) (Page, bool) {
	apex := sites.Apex(strings.ToLower(host))
	for _, org := range f.Orgs {
		for _, h := range org.Hosts {
			if sites.Apex(strings.ToLower(h)) == apex {
				return Page{
					Name: org.Name, Claims: org.Claims, None: org.None,
					Context: f.Context, Checked: f.Checked,
				}, true
			}
		}
	}
	return Page{}, false
}
