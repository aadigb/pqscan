package server

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"net/url"

	"github.com/aadigb/pqscan/internal/grade"
	"github.com/aadigb/pqscan/internal/og"
	"github.com/aadigb/pqscan/internal/probe"
	"github.com/aadigb/pqscan/internal/safety"
	"github.com/aadigb/pqscan/internal/share"
)

func present(res probe.Result) probe.Result {
	if res.Status == probe.StatusOK {
		return grade.Apply(res)
	}
	return res
}

type listView struct {
	Page
	Raw      string
	Err      string
	Rows     []cardView
	ShareURL string
}

func (s *Server) listPage(w http.ResponseWriter, r *http.Request) {
	view := listView{Page: Page{
		Title: "Check a list",
		Desc:  "Up to 20 public hostnames. Same handshake as a single check.",
	}}
	raw := ""
	if r.Method == http.MethodGet {
		raw = r.URL.Query().Get("hosts")
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, 5000)
		if err := r.ParseForm(); err != nil {
			view.Err = "That form could not be read."
			s.render(w, "list.html", view)
			return
		}
		raw = r.PostFormValue("hosts")
	}
	view.Raw = raw
	if strings.TrimSpace(raw) == "" {
		s.render(w, "list.html", view)
		return
	}
	if len(raw) > 4000 {
		view.Err = "That list is too long."
		s.render(w, "list.html", view)
		return
	}
	hosts, bad, err := splitHosts(raw)
	if err != nil {
		view.Err = err.Error()
		s.render(w, "list.html", view)
		return
	}
	ip := clientIP(r, s.cfg.TrustProxy)
	if !s.bulk.Allow(ip) {
		view.Err = "One list a minute. The ones below were not scanned."
		s.render(w, "list.html", view)
		return
	}
	rows := s.checkMany(r, hosts)
	for _, b := range bad {
		rows = append(rows, cardView{Host: b, Word: "SKIP", Meta: "not a public hostname", Href: "/"})
	}
	view.Rows = rows
	safe, total := 0, 0
	var names []string
	for _, row := range rows {
		if row.Word != "YES" && row.Word != "NO" {
			continue
		}
		total++
		names = append(names, row.Host)
		if row.Safe {
			safe++
		}
	}
	if total > 0 {
		q := url.QueryEscape(strings.Join(names, ","))
		link := s.base(r) + "/list?hosts=" + q
		view.Canonical = link
		view.OGImage = s.base(r) + "/og/list.png?hosts=" + q
		view.OGAlt = fmt.Sprintf("%d of %d on this list are quantum-safe", safe, total)
		view.ShareURL = share.Intent(share.List(safe, total, link))
	}
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, "list.html", view)
}

func (s *Server) leaderboardCard() og.Card {
	board := s.board()
	sw := s.switchFile()
	sub := ""
	if sw.PctKnown {
		sub = fmt.Sprintf("Tranco top %d: %.1f%% of finished handshakes", sw.Depth, sw.Pct)
	}
	return og.LeaderboardCard(board.QuantumSafe, board.Completed, sub)
}

func (s *Server) listCard(r *http.Request) og.Card {
	hosts, _, err := splitHosts(r.URL.Query().Get("hosts"))
	if err != nil || len(hosts) == 0 {
		return og.ListCard(0, 0)
	}
	safe, total := 0, 0
	for _, host := range hosts {
		res, _, code := s.measure(r.Context(), host, false, clientIP(r, s.cfg.TrustProxy))
		if code != http.StatusOK || res.Status != probe.StatusOK {
			continue
		}
		res = present(res)
		total++
		if res.QuantumSafe {
			safe++
		}
	}
	return og.ListCard(safe, total)
}

func splitHosts(raw string) (good []string, bad []string, err error) {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ',', '\n', '\r', '\t', ' ':
			return true
		default:
			return false
		}
	})
	seen := map[string]bool{}
	for _, field := range fields {
		if strings.TrimSpace(field) == "" {
			continue
		}
		host, nerr := safety.Normalize(field)
		if nerr != nil {
			label := field
			if len(label) > 40 {
				label = label[:40]
			}
			bad = append(bad, label)
			continue
		}
		if seen[host] {
			continue
		}
		seen[host] = true
		good = append(good, host)
	}
	if len(good) == 0 && len(bad) == 0 {
		return nil, nil, fmt.Errorf("paste at least one hostname")
	}
	if len(good) > 20 {
		return nil, nil, fmt.Errorf("20 hostnames at a time")
	}
	return good, bad, nil
}

func (s *Server) checkMany(r *http.Request, hosts []string) []cardView {
	out := make([]cardView, len(hosts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i, host := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, host string) {
			defer wg.Done()
			defer func() { <-sem }()
			// The bulk limiter already bounded this request. Don't also spend
			// the single-check budget, or a list of 20 dies at 8.
			res, _, _ := s.measure(r.Context(), host, true, "bulk:"+host)
			s.decorate(&res)
			res = present(res)
			card := cardView{Host: host, Href: "/check/" + host, Meta: res.Error}
			if res.Status == probe.StatusOK {
				card.Grade = res.Grade
				card.Safe = res.QuantumSafe
				card.Word = yesNo(res.QuantumSafe)
				card.Meta = strings.TrimSpace(res.Browser.TLSVersion + " · " + res.Browser.Group)
			} else if res.Status == probe.StatusBlocked {
				card.Word = "SKIP"
				card.Meta = res.Error
			} else {
				card.Word = "—"
				if card.Meta == "" {
					card.Meta = "did not finish"
				}
			}
			out[i] = card
		}(i, host)
	}
	wg.Wait()
	return out
}

func (s *Server) badge(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	if !strings.HasSuffix(file, ".svg") {
		http.NotFound(w, r)
		return
	}
	host := strings.TrimSuffix(file, ".svg")
	res, _, code := s.measure(r.Context(), host, false, clientIP(r, s.cfg.TrustProxy))
	word, fill := "unscanned", "#8a8a8a"
	if code == http.StatusBadRequest {
		word, fill = "blocked", "#8a8a8a"
		host = "pqscan"
	} else if res.Status == probe.StatusOK && res.QuantumSafe {
		word, fill = "YES", "#1b7f3b"
	} else if res.Status == probe.StatusOK {
		word, fill = "NO", "#c62828"
	}
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(badgeSVG(shownHost(host), word, fill)))
}

func shownHost(host string) string {
	if len(host) > 42 {
		return host[:39] + "..."
	}
	return host
}

func badgeSVG(host, word, fill string) string {
	var b strings.Builder
	b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" width="320" height="48" role="img">`)
	fmt.Fprintf(&b, `<title>%s %s</title>`, xmlEscape(host), xmlEscape(word))
	b.WriteString(`<rect width="320" height="48" rx="8" fill="#ffffff" stroke="#1976d2" stroke-width="2" stroke-dasharray="5 4"/>`)
	fmt.Fprintf(&b, `<text x="14" y="30" font-family="ui-sans-serif,system-ui,sans-serif" font-size="15" font-weight="700" fill="#222222">%s</text>`, xmlEscape(host))
	fmt.Fprintf(&b, `<text x="306" y="30" text-anchor="end" font-family="ui-sans-serif,system-ui,sans-serif" font-size="16" font-weight="800" fill="%s">%s</text>`, fill, xmlEscape(word))
	b.WriteString(`</svg>`)
	return b.String()
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
