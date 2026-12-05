// Package server is the pqscan site and JSON API.
package server

import (
	"context"
	"encoding/json"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aadigb/pqscan/pkg/cache"
	"github.com/aadigb/pqscan/pkg/compare"
	"github.com/aadigb/pqscan/pkg/deep"
	"github.com/aadigb/pqscan/pkg/disclose"
	"github.com/aadigb/pqscan/pkg/doomsday"
	"github.com/aadigb/pqscan/pkg/grade"
	"github.com/aadigb/pqscan/pkg/history"
	"github.com/aadigb/pqscan/pkg/leaderboard"
	"github.com/aadigb/pqscan/pkg/limit"
	"github.com/aadigb/pqscan/pkg/news"
	"github.com/aadigb/pqscan/pkg/og"
	"github.com/aadigb/pqscan/pkg/probe"
	"github.com/aadigb/pqscan/pkg/safety"
	"github.com/aadigb/pqscan/pkg/share"
	"github.com/aadigb/pqscan/pkg/sites"
	"github.com/aadigb/pqscan/pkg/web"
)

// Config is process configuration.
type Config struct {
	DataDir string
	// DataFS, when set, is the only place scan JSON is read. The server never
	// writes it. Vercel uses the embedded copy because the function has no
	// durable disk.
	DataFS     fs.FS
	PublicURL  string
	TrustProxy bool
	Checker    *probe.Checker
	// WarmNews refreshes curated-company feeds in the background.
	WarmNews bool
}

// Server serves HTML and JSON.
type Server struct {
	cfg      Config
	data     fs.FS
	checker  *probe.Checker
	news     *news.Fetcher
	results  *cache.TTL[probe.Result]
	stories  *cache.TTL[news.Bundle]
	deep     *cache.TTL[deep.Report]
	said     disclose.File
	pngs     *cache.TTL[[]byte]
	checks   *limit.Limiter
	checkAll *limit.Limiter
	bulk     *limit.Limiter
	mux      *http.ServeMux
	pages    map[string]*template.Template

	mu       sync.Mutex
	targets  map[string]leaderboard.Target
	targetAt time.Time
}

// New builds the server.
func New(cfg Config) (*Server, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = "data"
	}
	if cfg.Checker == nil {
		cfg.Checker = probe.NewChecker()
	}
	s := &Server{
		cfg:      cfg,
		data:     cfg.DataFS,
		checker:  cfg.Checker,
		news:     &news.Fetcher{},
		results:  cache.New[probe.Result](512),
		stories:  cache.New[news.Bundle](512),
		deep:     cache.New[deep.Report](256),
		pngs:     cache.New[[]byte](256),
		checks:   limit.New(8, time.Minute),
		checkAll: limit.New(60, time.Minute),
		bulk:     limit.New(2, time.Minute),
		mux:      http.NewServeMux(),
		pages:    map[string]*template.Template{},
		targets:  map[string]leaderboard.Target{},
	}
	s.said = s.loadDisclosures()
	for _, name := range []string{"home.html", "result.html", "changes.html", "message.html", "list.html", "learn.html"} {
		t, err := template.New("layout.html").Funcs(templateFuncs).ParseFS(web.Files, "templates/layout.html", "templates/"+name)
		if err != nil {
			return nil, err
		}
		s.pages[name] = t
	}
	static, err := fs.Sub(web.Files, "static")
	if err != nil {
		return nil, err
	}
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	s.mux.HandleFunc("GET /{$}", s.home)
	s.mux.HandleFunc("GET /changes", s.changes)
	s.mux.HandleFunc("GET /learn", s.learn)
	s.mux.HandleFunc("GET /list", s.listPage)
	s.mux.HandleFunc("POST /list", s.listPage)
	s.mux.HandleFunc("GET /badge/{file}", s.badge)
	s.mux.HandleFunc("GET /check", s.checkQuery)
	s.mux.HandleFunc("GET /check/{host}", s.checkPage)
	s.mux.HandleFunc("GET /site/{host}", s.checkPage)
	s.mux.HandleFunc("GET /og/{file}", s.ogImage)
	s.mux.HandleFunc("GET /favicon.svg", s.staticFile("favicon.svg", "image/svg+xml"))
	s.mux.HandleFunc("GET /favicon.ico", s.staticFile("favicon.ico", "image/x-icon"))
	s.mux.HandleFunc("GET /apple-touch-icon.png", s.staticFile("apple-touch-icon.png", "image/png"))
	s.mux.HandleFunc("GET /robots.txt", s.robots)
	s.mux.HandleFunc("GET /sitemap.xml", s.sitemap)
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	s.mux.HandleFunc("GET /api/check", s.apiCheck)
	s.mux.HandleFunc("GET /api/deep", s.apiDeep)
	s.mux.HandleFunc("GET /api/leaderboard", s.apiLeaderboard)
	s.mux.HandleFunc("GET /api/switch", s.apiSwitch)
	if cfg.WarmNews {
		go s.refreshNews()
	}
	return s, nil
}

func (s *Server) refreshNews() {
	s.warmNews()
	t := time.NewTicker(3 * time.Hour)
	defer t.Stop()
	for range t.C {
		s.warmNews()
	}
}

func (s *Server) warmNews() {
	seen := map[string]bool{}
	for _, t := range s.targetMap() {
		name := t.News
		if name == "" {
			name = t.Name
		}
		q := news.CompanyQuery(name)
		if q == "" || seen[q] {
			continue
		}
		seen[q] = true
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		b, err := s.news.For(ctx, q)
		cancel()
		if err == nil {
			s.stories.Set(q, b, 3*time.Hour)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rw := &statusWriter{ResponseWriter: w, code: 200}
	s.secure(rw)
	s.mux.ServeHTTP(rw, r)
	log.Printf("%s %s %d %s", r.Method, redact(r.URL.RequestURI()), rw.code, time.Since(start).Round(time.Millisecond))
}

func (s *Server) secure(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self'; form-action 'self'; base-uri 'self'; frame-ancestors 'none'")
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	board := s.board()
	sw := s.switchFile()
	hist := s.history()
	names := s.names()
	data := homeData(s.base(r), board, sw, s.switchHistory(), hist, names)
	s.render(w, "home.html", data)
}

func (s *Server) changes(w http.ResponseWriter, r *http.Request) {
	board := s.board()
	hist := s.history()
	data := changesData(s.base(r), board, hist, s.names())
	s.render(w, "changes.html", data)
}

func (s *Server) checkQuery(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("host")
	host, err := safety.Normalize(raw)
	if err != nil {
		s.message(w, http.StatusBadRequest, "That one doesn't count", err.Error())
		return
	}
	u := "/check/" + host
	if r.URL.Query().Get("fresh") == "1" {
		u += "?fresh=1"
	}
	http.Redirect(w, r, u, http.StatusSeeOther)
}

func (s *Server) checkPage(w http.ResponseWriter, r *http.Request) {
	res, source, code := s.measure(r.Context(), r.PathValue("host"), r.URL.Query().Get("fresh") == "1", clientIP(r, s.cfg.TrustProxy))
	if code == http.StatusBadRequest && res.Status == probe.StatusBlocked {
		s.message(w, code, "That one doesn't count", res.Error)
		return
	}
	if code == http.StatusTooManyRequests {
		s.message(w, code, "Slow down", res.Error)
		return
	}
	s.decorate(&res)
	res = present(res)
	data := s.resultData(r, res, source)
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, "result.html", data)
}

func (s *Server) apiDeep(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("domain")
	if q == "" {
		q = r.URL.Query().Get("host")
	}
	host, err := safety.Normalize(q)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	host = sites.Apex(host)
	if rep, ok := s.deep.Get(host); ok {
		writeJSON(w, http.StatusOK, rep)
		return
	}
	ip := clientIP(r, s.cfg.TrustProxy)
	if !s.checks.Allow(ip) || !s.checkAll.Allow("all") {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Too many checks. Try again in a minute."})
		return
	}
	graded := host
	if row, ok := s.boardResult(host); ok && row.CheckedHost != "" {
		graded = row.CheckedHost
	}
	rep := deep.Scan(r.Context(), s.checker, host, graded)
	s.deep.Set(host, rep, 15*time.Minute)
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) loadDisclosures() disclose.File {
	if s.data != nil {
		if f, err := disclose.Load(s.data, "disclosures.json"); err == nil {
			return f
		}
	}
	f, err := disclose.Load(os.DirFS(s.cfg.DataDir), "disclosures.json")
	if err != nil {
		return disclose.File{}
	}
	return f
}

func (s *Server) apiCheck(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("domain")
	if q == "" {
		q = r.URL.Query().Get("host")
	}
	res, _, code := s.measure(r.Context(), q, r.URL.Query().Get("fresh") == "1", clientIP(r, s.cfg.TrustProxy))
	s.decorate(&res)
	writeJSON(w, code, present(res))
}

func (s *Server) apiLeaderboard(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.board())
}

func (s *Server) apiSwitch(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.switchFile())
}

func (s *Server) ogImage(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	if file == "home.png" {
		s.writeCard(w, og.HomeCard(), "home")
		return
	}
	if file == "leaderboard.png" {
		s.writeCard(w, s.leaderboardCard(), "leaderboard")
		return
	}
	if file == "list.png" {
		s.writeCard(w, s.listCard(r), "list|"+r.URL.RawQuery)
		return
	}
	if file == "learn.png" {
		s.writeCard(w, og.Card{Host: "Is it", Line: "quantum-safe?", Accent: "quantum-safe?", Sub: "what the word means"}, "learn")
		return
	}
	host := strings.TrimSuffix(file, ".png")
	res, _, code := s.measure(r.Context(), host, false, clientIP(r, s.cfg.TrustProxy))
	if code == http.StatusBadRequest {
		s.writeCard(w, og.Card{Host: "Public names", Line: "only"}, "blocked")
		return
	}
	card := og.ResultCard(res.Host, res.Status, res.QuantumSafe)
	s.writeCard(w, card, res.Host+"|"+res.Status+"|"+strconv.FormatBool(res.QuantumSafe))
}

func (s *Server) writeCard(w http.ResponseWriter, card og.Card, key string) {
	if png, ok := s.pngs.Get(key); ok {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=600")
		_, _ = w.Write(png)
		return
	}
	if card.Footer == "" {
		card.Footer = s.cardFooter()
	}
	png, err := og.RenderPNG(card)
	if err != nil {
		http.Error(w, "image failed", http.StatusInternalServerError)
		return
	}
	s.pngs.Set(key, png, 10*time.Minute)
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=600")
	_, _ = w.Write(png)
}

func (s *Server) cardFooter() string {
	if host := s.brandHost(); host != "" {
		return host
	}
	return "Is it quantum-safe?"
}

func (s *Server) measure(ctx context.Context, raw string, fresh bool, ipKey string) (probe.Result, string, int) {
	host, err := safety.Normalize(raw)
	if err != nil {
		return probe.Result{Host: strings.TrimSpace(raw), Status: probe.StatusBlocked, Error: err.Error(), CheckedAt: time.Now().UTC()}, "blocked", http.StatusBadRequest
	}
	if !fresh {
		if cached, ok := s.results.Get(host); ok {
			return cached, "cache", http.StatusOK
		}
		if row, ok := s.boardResult(host); ok {
			return row, "leaderboard", http.StatusOK
		}
	}
	if !s.checks.Allow(ipKey) || !s.checkAll.Allow("all") {
		if row, ok := s.boardResult(host); ok {
			return row, "leaderboard", http.StatusOK
		}
		return probe.Result{Host: host, Status: probe.StatusError, Error: "Too many checks. Try again in a minute."}, "limited", http.StatusTooManyRequests
	}
	also := []string{}
	if t, ok := s.target(host); ok {
		also = t.Also
	}
	res := sites.Scan(ctx, s.checker, host, also)
	if t, ok := s.target(host); ok {
		res.Name = t.Name
		res.Short = t.Short
		res.Category = t.Category
		res.X = share.CleanHandle(t.X)
		res.NewsQuery = t.News
	}
	res = grade.Apply(res)
	ttl := 15 * time.Minute
	if res.Status != probe.StatusOK {
		ttl = 2 * time.Minute
	}
	if res.Status != probe.StatusBlocked {
		s.results.Set(host, res, ttl)
	}
	return res, "live", http.StatusOK
}

func (s *Server) decorate(res *probe.Result) {
	t, ok := s.target(res.Host)
	if !ok {
		return
	}
	if res.Name == "" {
		res.Name = t.Name
	}
	if res.Short == "" {
		res.Short = t.Short
	}
	if res.Category == "" {
		res.Category = t.Category
	}
	if res.X == "" {
		res.X = share.CleanHandle(t.X)
	}
	if res.NewsQuery == "" {
		res.NewsQuery = t.News
	}
}

func (s *Server) headlines(ctx context.Context, res probe.Result) news.Bundle {
	name := res.NewsQuery
	if name == "" {
		name = res.Name
	}
	if name == "" {
		name = labelOf(res.Host)
	}
	q := news.CompanyQuery(name)
	if b, ok := s.stories.Get(q); ok {
		return b
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	b, err := s.news.For(ctx, q)
	if err != nil {
		return news.Bundle{Kind: news.KindNone, Note: "No articles came back from the feeds. We don't make any up.", FetchedAt: time.Now().UTC()}
	}
	s.stories.Set(q, b, 3*time.Hour)
	return b
}

func (s *Server) resultData(r *http.Request, res probe.Result, source string) resultView {
	base := s.base(r)
	link := base + "/site/" + sites.Apex(res.Host)
	board := s.board()
	card := s.compare(res, board)
	clock := doomsday.Clock{}
	if res.Status == probe.StatusOK {
		clock = doomsday.For(res.QuantumSafe, res.Browser.Group, res.CertSignature)
	}
	story := history.Tell(s.history().Hosts[res.Host].Checks, res.Host)
	blurb := ""
	shareURL := ""
	nagURL := ""
	nagOK := false
	if res.Status == probe.StatusOK {
		blurb = share.Blurb(res.Host, link, res.QuantumSafe)
		shareURL = share.Intent(blurb)
		if text, ok := share.Nag(res.X, res.Host, link, res.QuantumSafe); ok {
			nagURL = share.Intent(text)
			nagOK = true
		} else if text, ok := share.Tell(res.Host, link, res.QuantumSafe); ok {
			nagURL = share.Intent(text)
			nagOK = true
		}
	}
	bundle := news.Bundle{Kind: news.KindNone, Note: "News loads with a finished scan."}
	if res.Status == probe.StatusOK {
		bundle = s.headlines(r.Context(), res)
	}
	title := res.Host
	desc := "Post-quantum TLS check."
	alt := res.Host
	if res.Status == probe.StatusOK {
		if res.QuantumSafe {
			title = res.Host + " is quantum-safe"
			alt = title
		} else {
			title = res.Host + " is NOT quantum-safe"
			alt = title
		}
		desc = res.Verdict + " " + res.Plain
	} else if res.Error != "" {
		title = res.Host + " could not be scanned"
		desc = res.Error
		alt = title
	}
	note := sourceNote(source, res, board)
	said, hasSaid := s.said.For(res.Host)
	return resultView{
		Page: Page{
			Title: title, Desc: clip(desc, 200), Canonical: link,
			OGImage: base + "/og/" + res.Host + ".png", OGAlt: alt,
		},
		Result: res, When: stamp(res.CheckedAt), Source: source, SourceNote: note,
		Compare: card, WidthClass: widthClass(card.Pct), Clock: clock, Story: story,
		ShareURL: shareURL, NagURL: nagURL, NagOK: nagOK,
		Means: grade.Means(res), Fix: grade.Fix(res),
		HNDL:       deep.HNDL(res.Status == probe.StatusOK && res.QuantumSafe, res.Browser.Group),
		CipherNote: deep.CipherNote(res.Browser.Cipher),
		Disclosure: said, HasDisclosure: hasSaid,
		BadgeURL: base + "/badge/" + sites.Apex(res.Host) + ".svg",
		News:     bundle,
	}
}

func (s *Server) compare(res probe.Result, board leaderboard.File) compare.Card {
	var cat, bank leaderboard.Category
	for _, c := range board.Categories {
		if c.ID == "banks" {
			bank = c
		}
		if c.ID == res.Category {
			cat = c
		}
	}
	on := false
	var stored probe.Result
	for _, row := range board.Results {
		if row.Host == res.Host {
			on = true
			stored = row
			if res.Category == "" {
				res.Category = row.Category
				for _, c := range board.Categories {
					if c.ID == res.Category {
						cat = c
					}
				}
			}
		}
	}
	name := res.Short
	if name == "" {
		name = res.Name
	}
	if name == "" {
		name = res.Host
	}
	return compare.Build(compare.Input{
		Host: res.Host, Name: name, Category: res.Category, OnList: on,
		StoredOK: stored.Status == probe.StatusOK, StoredSafe: stored.QuantumSafe,
		DisplayOK: res.Status == probe.StatusOK, DisplaySafe: res.QuantumSafe,
		Completed: cat.Completed, Safe: cat.QuantumSafe,
		BankCompleted: bank.Completed, BankSafe: bank.QuantumSafe,
	})
}

func (s *Server) render(w http.ResponseWriter, name string, data any) {
	t := s.pages[name]
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, "layout", data); err != nil {
		log.Printf("template %s: %v", name, err)
	}
}

func (s *Server) message(w http.ResponseWriter, code int, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	t := s.pages["message.html"]
	if err := t.ExecuteTemplate(w, "layout", messageView{
		Page: Page{Title: title, Desc: body},
		Head: title, Body: body,
	}); err != nil {
		log.Printf("message: %v", err)
	}
}

// defaultPublicURL is the live site. The apex redirects to www.
// PUBLIC_URL overrides this for previews and local runs.
const defaultPublicURL = "https://www.isitquantumsafe.com"

func (s *Server) base(r *http.Request) string {
	if s.cfg.PublicURL != "" {
		return strings.TrimRight(s.cfg.PublicURL, "/")
	}
	return defaultPublicURL
}

func (s *Server) board() leaderboard.File {
	var f leaderboard.File
	s.loadJSON("leaderboard.json", &f)
	return f
}

func (s *Server) switchFile() leaderboard.SwitchFile {
	var f leaderboard.SwitchFile
	s.loadJSON("switch.json", &f)
	return f
}

func (s *Server) switchHistory() []leaderboard.SwitchPoint {
	var pts []leaderboard.SwitchPoint
	s.loadJSON("switch_history.json", &pts)
	return pts
}

func (s *Server) history() history.File {
	var f history.File
	s.loadJSON("history.json", &f)
	if f.Hosts == nil {
		f.Hosts = map[string]history.Host{}
	}
	return f
}

// loadJSON reads a scan file from the embedded FS or from DataDir.
// Missing files leave v untouched. Nothing is written.
func (s *Server) loadJSON(name string, v any) {
	if s.data != nil {
		b, err := fs.ReadFile(s.data, name)
		if err != nil || len(b) == 0 {
			return
		}
		_ = json.Unmarshal(b, v)
		return
	}
	_, _ = leaderboard.ReadJSON(filepath.Join(s.cfg.DataDir, name), v)
}

func (s *Server) names() map[string]string {
	out := map[string]string{}
	for host, t := range s.targetMap() {
		name := t.Short
		if name == "" {
			name = t.Name
		}
		out[host] = name
	}
	return out
}

func (s *Server) target(host string) (leaderboard.Target, bool) {
	m := s.targetMap()
	if t, ok := m[host]; ok {
		return t, true
	}
	t, ok := m[sites.Apex(host)]
	return t, ok
}

func (s *Server) targetMap() map[string]leaderboard.Target {
	if s.data != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.targets) > 0 {
			return s.targets
		}
		var list []leaderboard.Target
		s.loadJSON("targets.json", &list)
		m := map[string]leaderboard.Target{}
		for _, t := range list {
			m[t.Host] = t
		}
		s.targets = m
		return m
	}
	path := filepath.Join(s.cfg.DataDir, "targets.json")
	info, err := os.Stat(path)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil && !info.ModTime().After(s.targetAt) && len(s.targets) > 0 {
		return s.targets
	}
	list, err := leaderboard.LoadTargets(path)
	if err != nil {
		return s.targets
	}
	m := map[string]leaderboard.Target{}
	for _, t := range list {
		m[t.Host] = t
	}
	s.targets = m
	if info != nil {
		s.targetAt = info.ModTime()
	}
	return m
}

func (s *Server) boardResult(host string) (probe.Result, bool) {
	apex := sites.Apex(host)
	for _, row := range s.board().Results {
		if (row.Host == host || row.Host == apex || sites.Apex(row.Host) == apex) && row.Status == probe.StatusOK {
			return row, true
		}
	}
	return probe.Result{}, false
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func clientIP(r *http.Request, trust bool) string {
	if trust {
		if ip := net.ParseIP(strings.TrimSpace(r.Header.Get("Fly-Client-IP"))); ip != nil {
			return ip.String()
		}
		if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
			first := strings.TrimSpace(strings.Split(fwd, ",")[0])
			if ip := net.ParseIP(first); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func redact(uri string) string {
	path, query, _ := strings.Cut(uri, "?")
	parts := strings.Split(path, "/")
	switch {
	case strings.HasPrefix(path, "/check/") && len(parts) >= 3:
		parts[2] = "[host]"
		path = strings.Join(parts, "/")
	case strings.HasPrefix(path, "/og/") && len(parts) >= 3 && parts[2] != "home.png":
		parts[2] = "[host]"
		path = strings.Join(parts, "/")
	}
	if strings.Contains(query, "host=") {
		return path + "?host=[host]"
	}
	if query != "" && !strings.Contains(query, "host=") {
		return path + "?" + query
	}
	return path
}

func labelOf(host string) string {
	host = strings.TrimPrefix(host, "www.")
	if i := strings.IndexByte(host, '.'); i > 0 {
		return host[:i]
	}
	return host
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2 Jan 2006 15:04 UTC")
}

func sourceNote(source string, res probe.Result, board leaderboard.File) string {
	switch source {
	case "leaderboard":
		return "This is the daily scan from " + stamp(board.ScannedAt) + ", the same result as the wall."
	case "cache":
		return "Checked " + stamp(res.CheckedAt) + ". Repeated lookups are served from a short memory cache and then dropped."
	case "live":
		return "Live check at " + stamp(res.CheckedAt) + ". Not stored past the memory cache."
	default:
		return ""
	}
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(code int) {
	s.code = code
	s.ResponseWriter.WriteHeader(code)
}
