// Package history keeps one row per domain per scan day.
// Rows come from the scanner. Nothing here invents a past result.
package history

import (
	"sort"
	"time"

	"github.com/aadigb/pqscan/pkg/probe"
)

// Snapshot is one day's measurement.
type Snapshot struct {
	Date         string `json:"date"`
	Status       string `json:"status"`
	QuantumSafe  bool   `json:"quantum_safe"`
	Grade        string `json:"grade,omitempty"`
	TLSVersion   string `json:"tls_version,omitempty"`
	BrowserGroup string `json:"browser_group,omitempty"`
	CheckedHost  string `json:"checked_host,omitempty"`
	Error        string `json:"error,omitempty"`
}

// Host is the series for one domain.
type Host struct {
	Checks []Snapshot `json:"checks"`
}

// File is data/history.json.
type File struct {
	UpdatedAt time.Time       `json:"updated_at"`
	Hosts     map[string]Host `json:"hosts"`
}

// Event is a real flip between two successful scans.
type Event struct {
	Host  string `json:"host"`
	Name  string `json:"name,omitempty"`
	Date  string `json:"date"`
	Kind  string `json:"kind"` // became or stopped
	Grade string `json:"grade,omitempty"`
}

const (
	Became  = "became"
	Stopped = "stopped"
	maxRows = 400
)

// SnapshotFrom copies the fields worth keeping.
func SnapshotFrom(day string, r probe.Result) Snapshot {
	return Snapshot{
		Date:         day,
		Status:       r.Status,
		QuantumSafe:  r.Status == probe.StatusOK && r.QuantumSafe,
		Grade:        r.Grade,
		TLSVersion:   r.Browser.TLSVersion,
		BrowserGroup: r.Browser.Group,
		CheckedHost:  r.CheckedHost,
		Error:        r.Error,
	}
}

// Apply inserts today's snapshots. A second run on the same day replaces
// that day's row. It returns the flips that today's rows introduced.
func Apply(f File, day string, rows map[string]Snapshot, names map[string]string, updated time.Time) (File, []Event) {
	if f.Hosts == nil {
		f.Hosts = map[string]Host{}
	}
	var events []Event
	hosts := make([]string, 0, len(rows))
	for host := range rows {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		snap := rows[host]
		snap.Date = day
		h := f.Hosts[host]
		prev, _ := lastOK(h.Checks)
		h.Checks = place(h.Checks, snap)
		if len(h.Checks) > maxRows {
			h.Checks = h.Checks[len(h.Checks)-maxRows:]
		}
		f.Hosts[host] = h
		if ev, ok := flip(host, names[host], prev, snap); ok {
			events = append(events, ev)
		}
	}
	f.UpdatedAt = updated.UTC()
	return f, events
}

func place(checks []Snapshot, s Snapshot) []Snapshot {
	for i := range checks {
		if checks[i].Date != s.Date {
			continue
		}
		// A later measurement the same day that disagrees is kept.
		// A repeat of the same verdict replaces the row.
		if checks[i].Status == s.Status && checks[i].QuantumSafe == s.QuantumSafe && checks[i].Grade == s.Grade && checks[i].CheckedHost == s.CheckedHost {
			checks[i] = s
			return checks
		}
	}
	checks = append(checks, s)
	sort.SliceStable(checks, func(a, b int) bool {
		return checks[a].Date < checks[b].Date
	})
	return checks
}

func lastOK(checks []Snapshot) (Snapshot, bool) {
	var found Snapshot
	ok := false
	for _, c := range checks {
		if c.Status != probe.StatusOK {
			continue
		}
		found = c
		ok = true
	}
	return found, ok
}

func lastOKBefore(checks []Snapshot, day string) (Snapshot, bool) {
	var found Snapshot
	ok := false
	for _, c := range checks {
		if c.Date >= day || c.Status != probe.StatusOK {
			continue
		}
		found = c
		ok = true
	}
	return found, ok
}

func flip(host, name string, prev Snapshot, next Snapshot) (Event, bool) {
	if prev.Status != probe.StatusOK || next.Status != probe.StatusOK {
		return Event{}, false
	}
	if prev.QuantumSafe == next.QuantumSafe {
		return Event{}, false
	}
	kind := Stopped
	if next.QuantumSafe {
		kind = Became
	}
	return Event{Host: host, Name: name, Date: next.Date, Kind: kind, Grade: next.Grade}, true
}

// Week keeps events whose date is within the seven days ending on end (inclusive).
func Week(events []Event, end string) []Event {
	cut, err := time.Parse("2006-01-02", end)
	if err != nil {
		return nil
	}
	start := cut.AddDate(0, 0, -6).Format("2006-01-02")
	var out []Event
	for _, e := range events {
		if e.Date >= start && e.Date <= end {
			out = append(out, e)
		}
	}
	return out
}

// AllFlips walks every stored series and returns every real flip.
func AllFlips(f File, names map[string]string) []Event {
	hosts := make([]string, 0, len(f.Hosts))
	for h := range f.Hosts {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	var out []Event
	for _, host := range hosts {
		var prev Snapshot
		have := false
		for _, snap := range f.Hosts[host].Checks {
			if snap.Status != probe.StatusOK {
				continue
			}
			if have {
				if ev, ok := flip(host, names[host], prev, snap); ok {
					out = append(out, ev)
				}
			}
			prev = snap
			have = true
		}
	}
	return out
}

// Story is the one line under a result.
type Story struct {
	Line   string
	Checks []Snapshot
}

// Tell describes the stored series. It does not infer a flip from a single row.
func Tell(checks []Snapshot, host string) Story {
	if len(checks) == 0 {
		return Story{Line: host + " is not in the daily history yet."}
	}
	copied := append([]Snapshot(nil), checks...)
	if len(copied) == 1 {
		return Story{
			Line:   "First scanned on " + human(copied[0].Date) + ". No earlier scan, so nothing has changed.",
			Checks: copied,
		}
	}
	var prev Snapshot
	have := false
	var last Event
	found := false
	okCount := 0
	for _, snap := range copied {
		if snap.Status != probe.StatusOK {
			continue
		}
		okCount++
		if have {
			if ev, ok := flip(host, "", prev, snap); ok {
				last = ev
				found = true
			}
		}
		prev = snap
		have = true
	}
	if okCount == 0 {
		return Story{Line: "The daily scan has not completed a handshake for " + host + " yet.", Checks: copied}
	}
	if !found {
		return Story{
			Line:   "No change across " + itoa(okCount) + " scans, from " + human(firstOK(copied)) + " to " + human(prev.Date) + ".",
			Checks: copied,
		}
	}
	word := "Stopped being quantum-safe"
	if last.Kind == Became {
		word = "Became quantum-safe"
	}
	return Story{Line: word + " on " + human(last.Date) + ".", Checks: copied}
}

func firstOK(checks []Snapshot) string {
	for _, c := range checks {
		if c.Status == probe.StatusOK {
			return c.Date
		}
	}
	return ""
}

func human(day string) string {
	t, err := time.Parse("2006-01-02", day)
	if err != nil {
		return day
	}
	return t.Format("2 Jan 2006")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
