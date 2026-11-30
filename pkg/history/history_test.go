package history

import (
	"testing"
	"time"

	"github.com/aadigb/pqscan/pkg/probe"
)

func snap(day, status string, safe bool) Snapshot {
	return Snapshot{Date: day, Status: status, QuantumSafe: safe, Grade: "D"}
}

func TestNoFlipOnFirstScan(t *testing.T) {
	rows := map[string]Snapshot{"chase.com": snap("2026-11-30", probe.StatusOK, false)}
	f, events := Apply(File{}, "2026-11-30", rows, map[string]string{"chase.com": "Chase"}, time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC))
	if len(events) != 0 {
		t.Fatal(events)
	}
	story := Tell(f.Hosts["chase.com"].Checks, "chase.com")
	if story.Line != "First scanned on 30 Nov 2026. No earlier scan, so nothing has changed." {
		t.Fatal(story.Line)
	}
	if len(Week(AllFlips(f, nil), "2026-11-30")) != 0 {
		t.Fatal("week should be empty")
	}
}

func TestBecameAndStopped(t *testing.T) {
	rows := map[string]Snapshot{"cloudflare.com": snap("2026-11-30", probe.StatusOK, false)}
	f, _ := Apply(File{}, "2026-11-30", rows, nil, time.Now())
	rows = map[string]Snapshot{"cloudflare.com": snap("2026-12-01", probe.StatusOK, true)}
	rows["cloudflare.com"] = Snapshot{Date: "2026-12-01", Status: probe.StatusOK, QuantumSafe: true, Grade: "A"}
	f, events := Apply(f, "2026-12-01", rows, map[string]string{"cloudflare.com": "Cloudflare"}, time.Now())
	if len(events) != 1 || events[0].Kind != Became || events[0].Date != "2026-12-01" {
		t.Fatal(events)
	}
	story := Tell(f.Hosts["cloudflare.com"].Checks, "cloudflare.com")
	if story.Line != "Became quantum-safe on 1 Dec 2026." {
		t.Fatal(story.Line)
	}
	rows = map[string]Snapshot{
		"cloudflare.com": {Date: "2026-12-02", Status: probe.StatusOK, QuantumSafe: false, Grade: "D"},
	}
	f, events = Apply(f, "2026-12-02", rows, nil, time.Now())
	if len(events) != 1 || events[0].Kind != Stopped {
		t.Fatal(events)
	}
	week := Week(AllFlips(f, nil), "2026-12-02")
	if len(week) != 2 {
		t.Fatalf("week %+v", week)
	}
	old := Week(AllFlips(f, nil), "2026-11-30")
	if len(old) != 0 {
		t.Fatal(old)
	}
}

func TestErrorDoesNotFlip(t *testing.T) {
	f, _ := Apply(File{}, "2026-11-30", map[string]Snapshot{
		"irs.gov": snap("2026-11-30", probe.StatusOK, false),
	}, nil, time.Now())
	f, events := Apply(f, "2026-12-01", map[string]Snapshot{
		"irs.gov": {Date: "2026-12-01", Status: probe.StatusError, Error: "timed out"},
	}, nil, time.Now())
	if len(events) != 0 {
		t.Fatal(events)
	}
	if len(f.Hosts["irs.gov"].Checks) != 2 {
		t.Fatal(f.Hosts["irs.gov"].Checks)
	}
}

func TestSameDayReplaces(t *testing.T) {
	f, _ := Apply(File{}, "2026-11-30", map[string]Snapshot{
		"a.com": snap("2026-11-30", probe.StatusOK, false),
	}, nil, time.Now())
	f, events := Apply(f, "2026-11-30", map[string]Snapshot{
		"a.com": {Date: "2026-11-30", Status: probe.StatusOK, QuantumSafe: true, Grade: "A"},
	}, nil, time.Now())
	if len(events) != 1 || events[0].Kind != Became {
		t.Fatal(events)
	}
	if len(f.Hosts["a.com"].Checks) != 2 || !f.Hosts["a.com"].Checks[1].QuantumSafe {
		t.Fatal(f.Hosts["a.com"].Checks)
	}
	story := Tell(f.Hosts["a.com"].Checks, "a.com")
	if story.Line != "Became quantum-safe on 30 Nov 2026." {
		t.Fatal(story.Line)
	}
}
