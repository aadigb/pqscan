// Package share builds the X intents. Handles that are not a real username
// are dropped rather than posted.
package share

import (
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
	return "@" + h + " why isn't " + host + " quantum-safe yet? " + permalink, true
}

// Blurb is the share text for a finished verdict.
func Blurb(host, permalink string, safe bool) string {
	if safe {
		return host + " is quantum-safe. Check yours: " + permalink
	}
	return host + " is NOT quantum-safe. Recorded traffic could be decrypted later if a large enough quantum computer is built. Check yours: " + permalink
}

// Intent is an X web intent for text.
func Intent(text string) string {
	return "https://x.com/intent/post?text=" + url.QueryEscape(text)
}
