package server

import (
	"fmt"
	"html/template"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aadigb/pqscan/pkg/compare"
	"github.com/aadigb/pqscan/pkg/disclose"
	"github.com/aadigb/pqscan/pkg/doomsday"
	"github.com/aadigb/pqscan/pkg/history"
	"github.com/aadigb/pqscan/pkg/leaderboard"
	"github.com/aadigb/pqscan/pkg/news"
	"github.com/aadigb/pqscan/pkg/probe"
	"github.com/aadigb/pqscan/pkg/share"
	"github.com/aadigb/pqscan/pkg/sites"
)

var templateFuncs = template.FuncMap{
	"fmtTime": func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format("2 Jan 2006")
	},
	"pct": func(f float64) string {
		return strconv.FormatFloat(f, 'f', 1, 64)
	},
}

// Page is the shared document head.
type Page struct {
	Title     string
	Desc      string
	Canonical string
	OGImage   string
	OGAlt     string
}

type homeView struct {
	Page
	Switch      switchView
	Categories  []catView
	Shame       []groupView
	Fame        []groupView
	Rows        []scanRow
	Failed      []failView
	Changes     []changeView
	ChangeNote  string
	Scanned     string
	HasScan     bool
	Completed   int
	QuantumSafe int
	FailedN     int
	Targets     int
	ShareURL    string
}

type switchView struct {
	Ready       bool
	Big         string
	PctLabel    string
	Completed   int
	Failed      int
	Attempted   int
	QuantumSafe int
	When        string
	ListID      string
	ListDate    string
	ListURL     string
	Depth       int
	Note        string
	Spark       template.HTML
	HistoryNote string
	WidthClass  string
}

type catView struct {
	ID         string
	Name       string
	Summary    string
	Pct        string
	Ratio      string
	WidthClass string
	Known      bool
}

type scanRow struct {
	Host       string
	Name       string
	Category   string
	CategoryID string
	Word       string
	Group      string
	TLS        string
	Grade      string
	Href       string
	Detail     string
	Safe       bool
	Rank       int
}

type groupView struct {
	Name  string
	Cards []cardView
}

type cardView struct {
	Host  string
	Name  string
	Grade string
	Word  string
	Meta  string
	Href  string
	Safe  bool
}

type failView struct {
	Host  string
	Name  string
	Error string
	Href  string
}

type changeView struct {
	Host     string
	Sentence string
	Href     string
	Became   bool
}

type resultView struct {
	Page
	Result        probe.Result
	When          string
	Source        string
	SourceNote    string
	Compare       compare.Card
	WidthClass    string
	Clock         doomsday.Clock
	Story         history.Story
	ShareURL      string
	NagURL        string
	NagOK         bool
	Means         string
	Fix           string
	HNDL          string
	CipherNote    string
	Disclosure    disclose.Page
	HasDisclosure bool
	BadgeURL      string
	News          news.Bundle
}

type messageView struct {
	Page
	Head string
	Body string
}

func homeData(base string, board leaderboard.File, sw leaderboard.SwitchFile, pts []leaderboard.SwitchPoint, hist history.File, names map[string]string) homeView {
	v := homeView{
		Page: Page{
			Title:   "Is it quantum-safe?",
			Desc:    "A real TLS handshake. Hybrid post-quantum key exchange, or it isn't. Then the banks, exchanges, and agencies that still fail.",
			OGImage: base + "/og/home.png", OGAlt: "Is it quantum-safe?",
			Canonical: base + "/",
		},
		Switch:      buildSwitch(sw, pts),
		Scanned:     stamp(board.ScannedAt),
		HasScan:     !board.ScannedAt.IsZero(),
		Completed:   board.Completed,
		QuantumSafe: board.QuantumSafe,
		FailedN:     board.Failed,
		Targets:     board.Targets,
	}
	if board.Completed > 0 {
		v.OGImage = base + "/og/leaderboard.png"
		v.OGAlt = fmt.Sprintf("%d of %d negotiated a hybrid", board.QuantumSafe, board.Completed)
		v.ShareURL = share.Intent(share.Wall(board.QuantumSafe, board.Completed, base+"/"))
	}
	for _, c := range board.Categories {
		ratio := fmt.Sprintf("%d of %d", c.QuantumSafe, c.Completed)
		pct := "—"
		if c.PctKnown {
			pct = strconv.FormatFloat(c.Pct, 'f', 0, 64) + "%"
		} else {
			ratio = "none finished"
		}
		v.Categories = append(v.Categories, catView{
			ID: c.ID, Name: c.Name, Summary: fmt.Sprintf("%s %d/%d", c.Name, c.QuantumSafe, c.Targets),
			Pct: pct, Ratio: ratio, Known: c.PctKnown, WidthClass: widthClass(c.Pct),
		})
	}
	order := map[string]int{}
	for i, id := range leaderboard.Order {
		order[id] = i
	}
	for _, r := range board.Results {
		cat := leaderboard.Names[r.Category]
		if cat == "" {
			cat = r.Category
		}
		row := scanRow{
			Host: r.Host, Name: displayName(r), Category: cat, CategoryID: r.Category,
			Href: "/site/" + r.Host, Detail: sites.Summary(r.Hosts),
		}
		if r.Status != probe.StatusOK {
			row.Word, row.Group, row.TLS, row.Grade = "—", "unreachable", "—", "—"
			row.Rank = 2
			v.Failed = append(v.Failed, failView{Host: r.Host, Name: r.Name, Error: r.Error, Href: row.Href})
		} else {
			row.Word = yesNo(r.QuantumSafe)
			row.Group = r.Browser.Group
			row.TLS = r.Browser.TLSVersion
			row.Grade = r.Grade
			row.Safe = r.QuantumSafe
			if r.QuantumSafe {
				row.Rank = 1
			}
		}
		v.Rows = append(v.Rows, row)
	}
	sort.Slice(v.Rows, func(i, j int) bool {
		a, b := v.Rows[i], v.Rows[j]
		if a.Rank != b.Rank {
			return a.Rank < b.Rank
		}
		if order[a.CategoryID] != order[b.CategoryID] {
			return order[a.CategoryID] < order[b.CategoryID]
		}
		return a.Host < b.Host
	})
	day := ""
	if !board.ScannedAt.IsZero() {
		day = board.ScannedAt.UTC().Format("2006-01-02")
	}
	flips := history.Week(history.AllFlips(hist, names), day)
	for _, e := range flips {
		name := e.Name
		if name == "" {
			name = e.Host
		}
		sentence := name + " stopped being quantum-safe on " + humanDay(e.Date) + "."
		if e.Kind == history.Became {
			sentence = name + " became quantum-safe on " + humanDay(e.Date) + "."
		}
		v.Changes = append(v.Changes, changeView{Host: e.Host, Sentence: sentence, Href: "/check/" + e.Host, Became: e.Kind == history.Became})
	}
	switch {
	case !v.HasScan:
		v.ChangeNote = "No daily scan has been saved yet."
	case len(history.AllFlips(hist, names)) == 0:
		v.ChangeNote = "Nothing has flipped. History starts with the scan on " + v.Scanned + ", and there is no earlier scan to compare."
	case len(v.Changes) == 0:
		v.ChangeNote = "Nothing on the list flipped in the seven days ending " + v.Scanned + "."
	default:
		v.ChangeNote = "Real flips from the saved scans. Not a guess."
	}
	return v
}

func changesData(base string, board leaderboard.File, hist history.File, names map[string]string) homeView {
	v := homeData(base, board, leaderboard.SwitchFile{}, nil, hist, names)
	v.Title = "Changed this week"
	v.Desc = "Sites on the curated list whose post-quantum result flipped between saved scans."
	v.Canonical = base + "/changes"
	v.OGImage = base + "/og/home.png"
	v.OGAlt = "pqscan changes"
	return v
}

func buildSwitch(sw leaderboard.SwitchFile, pts []leaderboard.SwitchPoint) switchView {
	if sw.ScannedAt.IsZero() {
		return switchView{Big: "—", HistoryNote: "No top-site scan yet."}
	}
	big := "—"
	label := "no handshake finished, so there is no percentage"
	if sw.PctKnown {
		big = strconv.FormatFloat(sw.Pct, 'f', 1, 64)
		label = "of the hosts that completed a handshake"
	}
	note := "One scan so far."
	if len(pts) > 1 {
		note = strconv.Itoa(len(pts)) + " daily scans."
	}
	return switchView{
		Ready: true, Big: big, PctLabel: label,
		Completed: sw.Completed, Failed: sw.Failed, Attempted: sw.Attempted, QuantumSafe: sw.QuantumSafe,
		When: stamp(sw.ScannedAt), ListID: sw.ListID, ListDate: sw.ListDate, ListURL: sw.ListURL,
		Depth: sw.Depth, Note: sw.Note, Spark: template.HTML(sparkSVG(pts)), HistoryNote: note,
		WidthClass: widthClass(sw.Pct),
	}
}

func groups(m map[string][]cardView, fame bool) []groupView {
	var out []groupView
	for _, id := range leaderboard.Order {
		cards := m[id]
		if len(cards) == 0 {
			continue
		}
		sort.Slice(cards, func(i, j int) bool {
			if gradeRank(cards[i].Grade) != gradeRank(cards[j].Grade) {
				if fame {
					return gradeRank(cards[i].Grade) > gradeRank(cards[j].Grade)
				}
				return gradeRank(cards[i].Grade) < gradeRank(cards[j].Grade)
			}
			return cards[i].Host < cards[j].Host
		})
		name := leaderboard.Names[id]
		if name == "" {
			name = id
		}
		out = append(out, groupView{Name: name, Cards: cards})
	}
	return out
}

func gradeRank(g string) int {
	switch g {
	case "F":
		return 0
	case "D":
		return 1
	case "C":
		return 2
	case "B":
		return 3
	case "A":
		return 4
	default:
		return 9
	}
}

func displayName(r probe.Result) string {
	if r.Name != "" {
		return r.Name
	}
	return r.Host
}

func yesNo(safe bool) string {
	if safe {
		return "YES"
	}
	return "NO"
}

func humanDay(day string) string {
	t, err := time.Parse("2006-01-02", day)
	if err != nil {
		return day
	}
	return t.Format("2 Jan 2006")
}

func widthClass(pct float64) string {
	n := int(pct + 0.5)
	if n < 0 {
		n = 0
	}
	if n > 100 {
		n = 100
	}
	return fmt.Sprintf("w%d", n)
}

func sparkSVG(pts []leaderboard.SwitchPoint) string {
	if len(pts) == 0 {
		return ""
	}
	const w, h = 240.0, 48.0
	yOf := func(p leaderboard.SwitchPoint) float64 {
		pct := p.Pct
		if !p.PctKnown {
			pct = 0
		}
		if pct < 0 {
			pct = 0
		}
		if pct > 100 {
			pct = 100
		}
		return h - 6 - (pct/100)*(h-12)
	}
	if len(pts) == 1 {
		return fmt.Sprintf(`<svg viewBox="0 0 240 48" class="spark" role="img" aria-label="one scan"><circle cx="228" cy="%.1f" r="4" fill="#1976d2"/></svg>`, yOf(pts[0]))
	}
	var b strings.Builder
	b.WriteString(`<svg viewBox="0 0 240 48" class="spark" role="img" aria-label="scan history"><polyline fill="none" stroke="#1976d2" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round" points="`)
	for i, p := range pts {
		x := 4 + float64(i)/float64(len(pts)-1)*(w-8)
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%.1f,%.1f", x, yOf(p))
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}
