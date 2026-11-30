package server

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/aadigb/pqscan/pkg/web"
)

func (s *Server) learn(w http.ResponseWriter, r *http.Request) {
	base := s.base(r)
	s.render(w, "learn.html", Page{
		Title:     "What quantum-safe means",
		Desc:      "Quantum-safe here means the handshake used a hybrid key exchange. It is about a future quantum computer and harvest-now-decrypt-later, not a break-in today.",
		Canonical: base + "/learn",
		OGImage:   base + "/og/learn.png",
		OGAlt:     "What quantum-safe means",
	})
}

func (s *Server) comparePage(w http.ResponseWriter, r *http.Request) {
	base := s.base(r)
	s.render(w, "compare.html", Page{
		Title:     "How this check compares",
		Desc:      "An honest look at PQC Toolbox, QuantumHello, CertKit, ArkAPI, and Myles Agnew's checker. Only features their public pages described on 30 Nov 2026.",
		Canonical: base + "/compare",
		OGImage:   base + "/og/compare.png",
		OGAlt:     "How this check compares",
	})
}

func (s *Server) robots(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "User-agent: *\nAllow: /\nSitemap: %s/sitemap.xml\n", s.base(r))
}

func (s *Server) sitemap(w http.ResponseWriter, r *http.Request) {
	base := s.base(r)
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	fmt.Fprintf(w, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	fmt.Fprintf(w, "<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n")
	for _, path := range []string{"/", "/learn", "/compare", "/list", "/changes"} {
		fmt.Fprintf(w, "  <url><loc>%s</loc></url>\n", xmlEscape(base+path))
	}
	fmt.Fprintf(w, "</urlset>\n")
}

func (s *Server) staticFile(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := web.Files.ReadFile("static/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(b)
	}
}

// brandHost is the host in the canonical origin, for cards.
func (s *Server) brandHost() string {
	u, err := url.Parse(s.base(nil))
	if err != nil {
		return ""
	}
	return u.Host
}
