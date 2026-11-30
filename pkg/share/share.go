// Package share builds the X intents. Handles that are not a real username
// are dropped rather than posted.
package share

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var handleRe = regexp.MustCompile(`^[A-Za-z0-9_]{1,15}$`)

// CleanHandle returns a username with the @ stripped, or empty if it is not
// a plausible X handle. Callers still have to have verified the account.
func CleanHandle(h string) string {
	h = strings.TrimSpace(strings.TrimPrefix(h, "@"))
	if !handleRe.MatchString(h) {
		return ""
	}
	return h
}

// Nag is the "why isn't this quantum-safe" post. It is empty when the site
// is already quantum-safe or when there is no handle.
func Nag(handle, host, permalink string, safe bool) (string, bool) {
	h := CleanHandle(handle)
	if h == "" || safe || host == "" || permalink == "" {
		return "", false
	}
	return fit("@"+h+" why isn't "+host+" quantum-safe yet?", permalink), true
}

// Tell is the "ask them to fix it" post. It does not post by itself.
// It is empty when the site is already quantum-safe.
func Tell(host, permalink string, safe bool) (string, bool) {
	if safe || host == "" || permalink == "" {
		return "", false
	}
	return fit(host+" still uses classical key exchange. Turn on a hybrid.", permalink), true
}

// Blurb is the share text for a finished verdict. It stays under 280 characters
// including the permalink.
func Blurb(host, permalink string, safe bool) string {
	if safe {
		return fit(host+" IS quantum-safe. Hybrid key exchange on this edge.", permalink)
	}
	return fit(host+" is NOT quantum-safe. Classical key exchange on this edge.", permalink)
}

// Wall is the leaderboard share. Counts must come from a real scan.
func Wall(safe, total int, permalink string) string {
	return fit(fmt.Sprintf("%d of %d finished scans negotiated a hybrid. See the wall.", safe, total), permalink)
}

// List is the share text for a list the caller just checked.
func List(safe, total int, permalink string) string {
	return fit(fmt.Sprintf("%d of %d on this list are quantum-safe.", safe, total), permalink)
}

func fit(text, permalink string) string {
	if permalink == "" {
		if len(text) > 280 {
			return text[:279] + "…"
		}
		return text
	}
	budget := 280 - 1 - len(permalink)
	if budget < 16 {
		if len(permalink) <= 280 {
			return permalink
		}
		return permalink[:280]
	}
	if len(text) > budget {
		text = strings.TrimSpace(text[:budget-1]) + "…"
	}
	out := text + " " + permalink
	if len(out) > 280 {
		return out[:280]
	}
	return out
}

// Intent is an X web intent for text.
func Intent(text string) string {
	return "https://x.com/intent/post?text=" + url.QueryEscape(text)
}
