// Command scan checks the curated list and a slice of the Tranco top list.
// It writes JSON. It does not invent a result for a host it could not reach.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/aadigb/pqscan/pkg/grade"
	"github.com/aadigb/pqscan/pkg/history"
	"github.com/aadigb/pqscan/pkg/leaderboard"
	"github.com/aadigb/pqscan/pkg/probe"
	"github.com/aadigb/pqscan/pkg/share"
	"github.com/aadigb/pqscan/pkg/sites"
	"github.com/aadigb/pqscan/pkg/tranco"
)

func main() {
	targetsPath := flag.String("targets", "data/targets.json", "curated list")
	boardPath := flag.String("leaderboard", "data/leaderboard.json", "curated results")
	historyPath := flag.String("history", "data/history.json", "per-domain history")
	switchPath := flag.String("switch", "data/switch.json", "top-site counter")
	switchHistPath := flag.String("switch-history", "data/switch_history.json", "counter history")
	skipSwitch := flag.Bool("skip-switch", false, "do not scan the Tranco list")
	onlySwitch := flag.Bool("only-switch", false, "only scan the Tranco list")
	trancoN := flag.Int("tranco-n", 500, "how many Tranco domains to scan")
	trancoList := flag.String("tranco-list", "", "Tranco list id (default: latest)")
	curatedN := flag.Int("concurrency", 12, "parallel curated scans")
	switchN := flag.Int("switch-concurrency", 36, "parallel top-site scans")
	flag.Parse()

	log.SetFlags(0)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()

	targets, err := leaderboard.LoadTargets(*targetsPath)
	if err != nil {
		log.Fatal(err)
	}
	full := probe.NewChecker()
	full.Timeout = 12 * time.Second
	quick := probe.NewChecker()
	quick.Timeout = 8 * time.Second

	if *onlySwitch {
		if err := scanTranco(ctx, quick, *trancoList, *trancoN, *switchN, *switchPath, *switchHistPath, time.Now().UTC()); err != nil {
			log.Fatal(err)
		}
		return
	}

	log.Printf("scanning %d curated hosts", len(targets))
	results := make([]probe.Result, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, *curatedN)
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, t leaderboard.Target) {
			defer wg.Done()
			defer func() { <-sem }()
			res := sites.Scan(ctx, full, t.Host, t.Also)
			// Keep the curated name as the row key so history stays on the same host.
			res.Host = t.Host
			res.Name = t.Name
			res.Short = t.Short
			res.Category = t.Category
			res.X = share.CleanHandle(t.X)
			res.NewsQuery = t.News
			res = grade.Apply(res)
			results[i] = res
			if res.Status == probe.StatusOK {
				log.Printf("  %s via %s %s %s %s", t.Host, res.CheckedHost, res.Grade, res.Browser.TLSVersion, res.Browser.Group)
			} else {
				log.Printf("  %s %s %s", t.Host, res.Status, res.Error)
			}
		}(i, t)
	}
	wg.Wait()

	now := time.Now().UTC()
	board := leaderboard.Build(now, runtime.Version(), results)
	if err := leaderboard.WriteJSON(*boardPath, board); err != nil {
		log.Fatal(err)
	}
	log.Printf("curated: %d finished, %d quantum-safe, %d failed", board.Completed, board.QuantumSafe, board.Failed)

	var hist history.File
	if _, err := leaderboard.ReadJSON(*historyPath, &hist); err != nil {
		log.Fatal(err)
	}
	day := now.Format("2006-01-02")
	rows := map[string]history.Snapshot{}
	names := map[string]string{}
	for _, res := range results {
		rows[res.Host] = history.SnapshotFrom(day, res)
		name := res.Short
		if name == "" {
			name = res.Name
		}
		names[res.Host] = name
	}
	hist, events := history.Apply(hist, day, rows, names, now)
	if err := leaderboard.WriteJSON(*historyPath, hist); err != nil {
		log.Fatal(err)
	}
	log.Printf("history flips today: %d", len(events))

	if *skipSwitch {
		return
	}
	if err := scanTranco(ctx, quick, *trancoList, *trancoN, *switchN, *switchPath, *switchHistPath, now); err != nil {
		log.Printf("top-site scan failed: %v", err)
		log.Printf("curated results were saved; the previous counter was left in place")
		os.Exit(1)
	}
}

func scanTranco(ctx context.Context, c *probe.Checker, listID string, n, workers int, switchPath, histPath string, now time.Time) error {
	var list tranco.List
	var err error
	if listID != "" {
		list.ID = listID
	} else {
		list, err = tranco.Latest(ctx, nil)
		if err != nil {
			return err
		}
	}
	log.Printf("downloading Tranco %s", list.ID)
	list, err = tranco.Download(ctx, nil, list, n)
	if err != nil {
		return err
	}
	if len(list.Hosts) == 0 {
		return fmt.Errorf("tranco list was empty")
	}
	log.Printf("scanning %d Tranco hosts", len(list.Hosts))
	rows := make([]leaderboard.SwitchRow, len(list.Hosts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	var done int
	var mu sync.Mutex
	for i, host := range list.Hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, host string) {
			defer wg.Done()
			defer func() { <-sem }()
			res := c.Quick(ctx, host)
			checked := host
			viaWWW := false
			if res.Status != probe.StatusOK && !strings.HasPrefix(host, "www.") {
				altHost := "www." + host
				alt := c.Quick(ctx, altHost)
				if alt.Status == probe.StatusOK {
					res = alt
					checked = altHost
					viaWWW = true
				}
			}
			row := leaderboard.SwitchRow{
				Host: host, Status: res.Status, QuantumSafe: res.Status == probe.StatusOK && res.QuantumSafe,
				TLSVersion: res.Browser.TLSVersion, Group: res.Browser.Group, Error: res.Error, IP: res.IP,
			}
			if viaWWW {
				row.CheckedHost = checked
			}
			if res.Status == probe.StatusBlocked {
				row.Status = probe.StatusError
				if row.Error == "" {
					row.Error = "skipped"
				}
			}
			rows[i] = row
			mu.Lock()
			done++
			if done%50 == 0 || done == len(list.Hosts) {
				log.Printf("  tranco %d/%d", done, len(list.Hosts))
			}
			mu.Unlock()
		}(i, host)
	}
	wg.Wait()

	sw := leaderboard.SwitchFile{
		Source: "Tranco", ListID: list.ID, ListDate: list.Date, ListURL: list.Page,
		Depth: len(rows), ScannedAt: now, Attempted: len(rows), Results: rows,
	}
	if sw.ListURL == "" && list.ID != "" {
		sw.ListURL = "https://tranco-list.eu/list/" + list.ID
	}
	for _, row := range rows {
		if row.CheckedHost != "" {
			sw.RetriedWWW++
			sw.RecoveredWWW++
		} else if row.Status != probe.StatusOK && !strings.HasPrefix(row.Host, "www.") {
			sw.RetriedWWW++
		}
		if row.Status != probe.StatusOK {
			sw.Failed++
			continue
		}
		sw.Completed++
		if row.QuantumSafe {
			sw.QuantumSafe++
		}
	}
	pct, known := leaderboard.PctOfCompleted(sw.QuantumSafe, sw.Completed)
	sw.Pct, sw.PctKnown = pct, known
	sw.Note = fmt.Sprintf(
		"Share of Tranco top %d pay-level domains whose browser-like TLS handshake negotiated X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. If the bare name did not finish, the scan tried www.<domain> once. Counted only among hosts that finished (%d of %d). %d of those finished on www instead of the bare name. The other %d are still unscanned, not classical. List %s, dated %s. https://tranco-list.eu/list/%s",
		sw.Depth, sw.Completed, sw.Attempted, sw.RecoveredWWW, sw.Failed, sw.ListID, orDash(sw.ListDate), sw.ListID,
	)
	if err := leaderboard.WriteJSON(switchPath, sw); err != nil {
		return err
	}
	var points []leaderboard.SwitchPoint
	if _, err := leaderboard.ReadJSON(histPath, &points); err != nil {
		return err
	}
	points = leaderboard.UpsertPoint(points, leaderboard.SwitchPoint{
		Date: now.Format("2006-01-02"), ListID: sw.ListID, Depth: sw.Depth,
		Completed: sw.Completed, QuantumSafe: sw.QuantumSafe, Pct: sw.Pct, PctKnown: sw.PctKnown,
	})
	if err := leaderboard.WriteJSON(histPath, points); err != nil {
		return err
	}
	if known {
		log.Printf("tranco top %d: %.1f%% quantum-safe (%d/%d finished, %d failed)", sw.Depth, sw.Pct, sw.QuantumSafe, sw.Completed, sw.Failed)
	} else {
		log.Printf("tranco top %d: no handshake finished", sw.Depth)
	}
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
