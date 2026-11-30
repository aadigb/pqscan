// Package leaderboard is the curated list and the JSON the site reads.
package leaderboard

import (
	"encoding/json"
	"os"
	"sort"
	"time"

	"github.com/aadigb/pqscan/pkg/probe"
)

// Order is the category order on the page.
var Order = []string{"banks", "crypto", "tech", "government", "universities"}

// Names are the short labels for those ids.
var Names = map[string]string{
	"banks":        "Banks",
	"crypto":       "Crypto",
	"tech":         "Tech",
	"government":   "Government",
	"universities": "Universities",
}

// Target is one curated hostname.
type Target struct {
	Host     string   `json:"host"`
	Name     string   `json:"name"`
	Short    string   `json:"short"`
	Category string   `json:"category"`
	X        string   `json:"x,omitempty"`
	News     string   `json:"news,omitempty"`
	Also     []string `json:"also,omitempty"`
}

// Category is the tally for one group.
type Category struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Targets     int     `json:"targets"`
	Completed   int     `json:"completed"`
	Failed      int     `json:"failed"`
	QuantumSafe int     `json:"quantum_safe"`
	Pct         float64 `json:"pct"`
	PctKnown    bool    `json:"pct_known"`
}

// File is data/leaderboard.json.
type File struct {
	ScannedAt   time.Time      `json:"scanned_at"`
	GoVersion   string         `json:"go_version"`
	Targets     int            `json:"targets"`
	Completed   int            `json:"completed"`
	Failed      int            `json:"failed"`
	QuantumSafe int            `json:"quantum_safe"`
	Categories  []Category     `json:"categories"`
	Results     []probe.Result `json:"results"`
}

// SwitchRow is one top-site handshake.
type SwitchRow struct {
	Host        string `json:"host"`
	CheckedHost string `json:"checked_host,omitempty"`
	Status      string `json:"status"`
	QuantumSafe bool   `json:"quantum_safe"`
	TLSVersion  string `json:"tls_version,omitempty"`
	Group       string `json:"group,omitempty"`
	Error       string `json:"error,omitempty"`
	IP          string `json:"ip,omitempty"`
}

// SwitchFile is the latest top-site counter.
type SwitchFile struct {
	Source       string      `json:"source"`
	ListID       string      `json:"list_id"`
	ListDate     string      `json:"list_date,omitempty"`
	ListURL      string      `json:"list_url"`
	Depth        int         `json:"depth"`
	ScannedAt    time.Time   `json:"scanned_at"`
	Attempted    int         `json:"attempted"`
	Completed    int         `json:"completed"`
	Failed       int         `json:"failed"`
	RetriedWWW   int         `json:"retried_www,omitempty"`
	RecoveredWWW int         `json:"recovered_www,omitempty"`
	QuantumSafe  int         `json:"quantum_safe"`
	Pct          float64     `json:"pct"`
	PctKnown     bool        `json:"pct_known"`
	Note         string      `json:"note"`
	Results      []SwitchRow `json:"results"`
}

// SwitchPoint is one day of the counter, for the sparkline.
type SwitchPoint struct {
	Date        string  `json:"date"`
	ListID      string  `json:"list_id"`
	Depth       int     `json:"depth"`
	Completed   int     `json:"completed"`
	QuantumSafe int     `json:"quantum_safe"`
	Pct         float64 `json:"pct"`
	PctKnown    bool    `json:"pct_known"`
}

// Build tallies a curated scan. Failed handshakes are not counted as classical.
func Build(when time.Time, goVersion string, results []probe.Result) File {
	out := File{ScannedAt: when.UTC(), GoVersion: goVersion, Results: results}
	by := map[string]*Category{}
	for _, id := range Order {
		by[id] = &Category{ID: id, Name: Names[id]}
	}
	sort.Slice(results, func(i, j int) bool {
		if results[i].Category != results[j].Category {
			return catRank(results[i].Category) < catRank(results[j].Category)
		}
		return results[i].Host < results[j].Host
	})
	out.Results = results
	for _, r := range results {
		c := by[r.Category]
		if c == nil {
			c = &Category{ID: r.Category, Name: r.Category}
			by[r.Category] = c
		}
		c.Targets++
		out.Targets++
		if r.Status != probe.StatusOK {
			c.Failed++
			out.Failed++
			continue
		}
		c.Completed++
		out.Completed++
		if r.QuantumSafe {
			c.QuantumSafe++
			out.QuantumSafe++
		}
	}
	for _, id := range Order {
		c := by[id]
		if c.Targets == 0 {
			continue
		}
		if c.Completed > 0 {
			c.Pct = float64(c.QuantumSafe) / float64(c.Completed) * 100
			c.PctKnown = true
		}
		out.Categories = append(out.Categories, *c)
	}
	return out
}

func catRank(id string) int {
	for i, c := range Order {
		if c == id {
			return i
		}
	}
	return len(Order)
}

// PctOfCompleted is the share of finished handshakes, or false when none finished.
func PctOfCompleted(safe, completed int) (float64, bool) {
	if completed <= 0 {
		return 0, false
	}
	return float64(safe) / float64(completed) * 100, true
}

// UpsertPoint replaces the point for the same date or appends it.
func UpsertPoint(points []SwitchPoint, p SwitchPoint) []SwitchPoint {
	if len(points) > 0 && points[len(points)-1].Date == p.Date {
		points[len(points)-1] = p
		return points
	}
	return append(points, p)
}

// LoadTargets reads the curated list.
func LoadTargets(path string) ([]Target, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var t []Target
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, err
	}
	return t, nil
}

// WriteJSON writes v as indented JSON via a temp file.
func WriteJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadJSON loads a JSON file. A missing file is not an error; ok is false.
func ReadJSON(path string, v any) (bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if len(b) == 0 {
		return false, nil
	}
	if err := json.Unmarshal(b, v); err != nil {
		return false, err
	}
	return true, nil
}
