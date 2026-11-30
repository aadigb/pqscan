// Package tranco reads the Tranco top-site list.
// https://tranco-list.eu/ — a research ranking combined from CrUX, Farsight,
// Majestic, Cloudflare Radar, and Cisco Umbrella.
package tranco

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode"
)

// List is one published ranking.
type List struct {
	ID       string
	Date     string
	Download string
	Page     string
	Hosts    []string
}

type meta struct {
	ListID    string `json:"list_id"`
	Download  string `json:"download"`
	CreatedOn string `json:"created_on"`
	Available bool   `json:"available"`
}

// Latest asks Tranco for the newest daily list id. It does not download the file.
func Latest(ctx context.Context, client *http.Client) (List, error) {
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://tranco-list.eu/api/lists/date/latest", nil)
	if err != nil {
		return List{}, err
	}
	req.Header.Set("User-Agent", "pqscan/1.0 (+https://github.com/aadigb/pqscan)")
	res, err := client.Do(req)
	if err != nil {
		return List{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return List{}, fmt.Errorf("tranco list api: %s", res.Status)
	}
	var m meta
	if err := json.NewDecoder(res.Body).Decode(&m); err != nil {
		return List{}, err
	}
	if m.ListID == "" || !m.Available {
		return List{}, fmt.Errorf("tranco list unavailable")
	}
	date := m.CreatedOn
	if len(date) >= 10 {
		date = date[:10]
	}
	return List{
		ID:       m.ListID,
		Date:     date,
		Download: m.Download,
		Page:     "https://tranco-list.eu/list/" + m.ListID,
	}, nil
}

// Download pulls the first n pay-level domains from a list.
func Download(ctx context.Context, client *http.Client, list List, n int) (List, error) {
	if client == nil {
		client = http.DefaultClient
	}
	if list.Download == "" {
		if list.ID == "" {
			return List{}, fmt.Errorf("no tranco list")
		}
		list.Download = "https://tranco-list.eu/download/" + list.ID + "/1000000"
		list.Page = "https://tranco-list.eu/list/" + list.ID
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, list.Download, nil)
	if err != nil {
		return List{}, err
	}
	req.Header.Set("User-Agent", "pqscan/1.0 (+https://github.com/aadigb/pqscan)")
	res, err := client.Do(req)
	if err != nil {
		return List{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return List{}, fmt.Errorf("tranco download: %s", res.Status)
	}
	hosts, err := Parse(res.Body, n)
	if err != nil {
		return List{}, err
	}
	list.Hosts = hosts
	return list, nil
}

// Parse reads a Tranco CSV (rank,domain) and returns the first n domains.
func Parse(r io.Reader, n int) ([]string, error) {
	if n < 1 {
		return nil, fmt.Errorf("empty tranco slice")
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var out []string
	for sc.Scan() && len(out) < n {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		host := line
		if i := strings.IndexByte(line, ','); i >= 0 {
			rank, domain := line[:i], line[i+1:]
			if !digits(rank) {
				continue
			}
			host = domain
		}
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			continue
		}
		out = append(out, host)
	}
	return out, sc.Err()
}

func digits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}
