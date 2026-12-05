package deep

import (
	"strings"

	"github.com/aadigb/pqscan/pkg/safety"
	"github.com/aadigb/pqscan/pkg/sites"
)

// Prefixes are the extra names tried for every domain.
var Prefixes = []string{"www", "login", "secure", "online", "api", "m", "mobile", "auth"}

// RelatedNames builds the extra public names. ct names that are not under
// the apex are dropped. The list is capped.
func RelatedNames(apex string, ct []string, cap int) []string {
	if cap <= 0 {
		cap = 8
	}
	apex = sites.Apex(strings.ToLower(strings.TrimSpace(apex)))
	seen := map[string]bool{apex: true}
	var out []string
	add := func(host string) {
		n, err := safety.Normalize(host)
		if err != nil || seen[n] || len(out) >= cap {
			return
		}
		if n != apex && !strings.HasSuffix(n, "."+apex) {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	for _, p := range Prefixes {
		add(p + "." + apex)
	}
	for _, raw := range ct {
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == '\n' || r == ',' || r == ' '
		}) {
			part = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(part)), "*.")
			add(part)
		}
	}
	return out
}
