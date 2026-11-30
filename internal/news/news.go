// Package news reads public RSS and GDELT feeds. It never invents an article.
package news

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	KindRelated  = "related"
	KindFallback = "fallback"
	KindNone     = "none"

	FeedGoogle = "google-news"
	FeedGDELT  = "gdelt"

	fallbackQuery = `post-quantum (encryption OR TLS OR "ML-KEM" OR "harvest now")`
)

// Article is one real item from a feed.
type Article struct {
	Title     string    `json:"title"`
	URL       string    `json:"url"`
	Source    string    `json:"source"`
	Published time.Time `json:"published"`
}

// Bundle is what the page renders.
type Bundle struct {
	Query      string    `json:"query"`
	Kind       string    `json:"kind"`
	SourceFeed string    `json:"source_feed,omitempty"`
	Articles   []Article `json:"articles"`
	FetchedAt  time.Time `json:"fetched_at"`
	Note       string    `json:"note,omitempty"`
}

// Fetcher talks to Google News RSS and, if that fails, GDELT.
type Fetcher struct {
	Client *http.Client
	Now    func() time.Time
}

func (f *Fetcher) client() *http.Client {
	if f.Client != nil {
		return f.Client
	}
	return &http.Client{Timeout: 8 * time.Second}
}

func (f *Fetcher) now() time.Time {
	if f.Now != nil {
		return f.Now().UTC()
	}
	return time.Now().UTC()
}

// CompanyQuery builds the feed query for a display name.
func CompanyQuery(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	return `"` + strings.ReplaceAll(name, `"`, "") + `" (security OR breach OR encryption OR hack OR cyber)`
}

// For returns company news, or general post-quantum news when the company
// query has nothing relevant. An empty bundle means the feeds returned nothing.
func (f *Fetcher) For(ctx context.Context, companyQuery string) (Bundle, error) {
	if companyQuery != "" {
		if b, ok := f.try(ctx, companyQuery, KindRelated, true); ok {
			return b, nil
		}
	}
	if b, ok := f.try(ctx, fallbackQuery, KindFallback, false); ok {
		b.Note = "Nothing relevant came back for this name. These are recent post-quantum stories instead."
		return b, nil
	}
	return Bundle{
		Query:     companyQuery,
		Kind:      KindNone,
		FetchedAt: f.now(),
		Note:      "No articles came back from the feeds. We don't make any up.",
	}, nil
}

func (f *Fetcher) try(ctx context.Context, query, kind string, filter bool) (Bundle, bool) {
	if arts, err := f.google(ctx, query); err == nil {
		arts = clean(arts, filter)
		if len(arts) > 0 {
			return Bundle{Query: query, Kind: kind, SourceFeed: FeedGoogle, Articles: cap4(arts), FetchedAt: f.now()}, true
		}
	}
	if arts, err := f.gdelt(ctx, query); err == nil {
		arts = clean(arts, filter)
		if len(arts) > 0 {
			return Bundle{Query: query, Kind: kind, SourceFeed: FeedGDELT, Articles: cap4(arts), FetchedAt: f.now()}, true
		}
	}
	return Bundle{}, false
}

func (f *Fetcher) google(ctx context.Context, query string) ([]Article, error) {
	u := "https://news.google.com/rss/search?hl=en-US&gl=US&ceid=US:en&q=" + url.QueryEscape(query)
	body, err := f.get(ctx, u)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	return ParseRSS(body)
}

func (f *Fetcher) gdelt(ctx context.Context, query string) ([]Article, error) {
	u := "https://api.gdeltproject.org/api/v2/doc/doc?mode=ArtList&format=json&maxrecords=8&sort=DateDesc&query=" + url.QueryEscape(query)
	body, err := f.get(ctx, u)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	return ParseGDELT(body)
}

func (f *Fetcher) get(ctx context.Context, u string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pqscan/1.0 (+https://github.com/aadigb/pqscan)")
	req.Header.Set("Accept", "application/rss+xml, application/xml, application/json, text/xml")
	res, err := f.client().Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, errStatus(res.StatusCode)
	}
	return res.Body, nil
}

type statusErr int

func (s statusErr) Error() string { return "feed status" }
func errStatus(code int) error    { return statusErr(code) }

type rssDoc struct {
	XMLName xml.Name `xml:"rss"`
	Channel struct {
		Items []rssItem `xml:"item"`
	} `xml:"channel"`
}

type rssItem struct {
	Title   string `xml:"title"`
	Link    string `xml:"link"`
	PubDate string `xml:"pubDate"`
	Source  struct {
		URL  string `xml:"url,attr"`
		Name string `xml:",chardata"`
	} `xml:"source"`
}

// ParseRSS reads a Google News RSS document.
func ParseRSS(r io.Reader) ([]Article, error) {
	var doc rssDoc
	dec := xml.NewDecoder(r)
	dec.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) { return input, nil }
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	var out []Article
	for _, item := range doc.Channel.Items {
		title := strings.TrimSpace(html.UnescapeString(item.Title))
		source := strings.TrimSpace(html.UnescapeString(item.Source.Name))
		if source != "" {
			suffix := " - " + source
			title = strings.TrimSpace(strings.TrimSuffix(title, suffix))
		}
		published, err := parseRFC(item.PubDate)
		if err != nil {
			continue
		}
		link := strings.TrimSpace(item.Link)
		if !httpURL(link) || title == "" || source == "" {
			continue
		}
		out = append(out, Article{Title: title, URL: link, Source: source, Published: published.UTC()})
	}
	return out, nil
}

type gdeltDoc struct {
	Articles []struct {
		URL      string `json:"url"`
		Title    string `json:"title"`
		SeenDate string `json:"seendate"`
		Domain   string `json:"domain"`
	} `json:"articles"`
}

// ParseGDELT reads a GDELT ArtList JSON document.
func ParseGDELT(r io.Reader) ([]Article, error) {
	var doc gdeltDoc
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, err
	}
	var out []Article
	for _, item := range doc.Articles {
		title := strings.TrimSpace(html.UnescapeString(item.Title))
		published, err := parseGDELTDate(item.SeenDate)
		if err != nil || title == "" || !httpURL(item.URL) {
			continue
		}
		source := strings.TrimSpace(item.Domain)
		if source == "" {
			if u, err := url.Parse(item.URL); err == nil {
				source = u.Hostname()
			}
		}
		if source == "" {
			continue
		}
		out = append(out, Article{Title: title, URL: item.URL, Source: source, Published: published.UTC()})
	}
	return out, nil
}

func parseRFC(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC1123Z, time.RFC1123, time.RFC1123Z, "Mon, 02 Jan 2006 15:04:05 MST"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errStatus(0)
}

func parseGDELTDate(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{"20060102T150405Z", "20060102T150405"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errStatus(0)
}

var keywords = []string{
	"security", "breach", "hack", "cyber", "encrypt", "ransomware", "leak",
	"vulnerab", "malware", "privacy", "quantum", "tls", "ssl", "certificate",
	"phish", "stolen", "attack", "fraud", "credential", "password", "spyware",
	"intrusion", "compromise", "exposed", "incident", "zero-day", "zeroday",
	"decrypt", "outage",
}

// Relevant reports whether a title looks like a security story.
func Relevant(title string) bool {
	t := strings.ToLower(title)
	for _, k := range keywords {
		if strings.Contains(t, k) {
			return true
		}
	}
	return false
}

func clean(in []Article, filter bool) []Article {
	var out []Article
	for _, a := range in {
		if a.Title == "" || a.Source == "" || a.URL == "" || a.Published.IsZero() {
			continue
		}
		if !httpURL(a.URL) {
			continue
		}
		if filter && !Relevant(a.Title) {
			continue
		}
		out = append(out, a)
	}
	return out
}

func cap4(in []Article) []Article {
	if len(in) > 4 {
		return in[:4]
	}
	return in
}

func httpURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http"
}
