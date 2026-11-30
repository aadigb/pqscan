// Package grade turns a finished handshake into a letter and a plain sentence.
// It does not open connections and it does not call a model.
package grade

import (
	"fmt"
	"strings"

	"github.com/aadigb/pqscan/internal/probe"
)

// Apply fills the verdict fields on a successful result.
// A failed or blocked result is returned unchanged.
func Apply(r probe.Result) probe.Result {
	if r.Status != probe.StatusOK {
		r.QuantumSafe = false
		r.Grade = ""
		r.Verdict = ""
		r.Plain = ""
		return r
	}
	pq := r.Browser.OK && r.Browser.GroupPQ
	legacyOn := r.Legacy10 == probe.LegacyAccepted || r.Legacy11 == probe.LegacyAccepted
	serverCan := r.PQOnly.OK && r.PQOnly.GroupPQ
	r.QuantumSafe = pq
	switch {
	case pq && !legacyOn:
		r.Grade = "A"
		r.Verdict = "Quantum-safe encryption: YES"
	case pq && legacyOn:
		r.Grade = "B"
		r.Verdict = "Quantum-safe encryption: YES"
	case serverCan:
		r.Grade = "C"
		r.Verdict = "Quantum-safe encryption: NO"
	case r.Browser.TLSVersion == "TLS 1.3":
		r.Grade = "D"
		r.Verdict = "Quantum-safe encryption: NO"
	default:
		r.Grade = "F"
		r.Verdict = "Quantum-safe encryption: NO"
	}
	r.CertNote = certNote(r.CertSignature)
	r.Plain = plain(r)
	r.Scope = scope(r)
	return r
}

func plain(r probe.Result) string {
	group := or(r.Browser.Group, "an unnamed group")
	version := or(r.Browser.TLSVersion, "an unknown TLS version")
	var b strings.Builder
	switch r.Grade {
	case "A", "B":
		fmt.Fprintf(&b, "A Chrome-like client negotiated %s on TLS 1.3. Traffic recorded today stays secret even if a cryptographically relevant quantum computer shows up later.", group)
		if r.Grade == "B" {
			fmt.Fprintf(&b, " This edge still accepted %s. Modern browsers will not use that. An old client would, and that handshake is not quantum-safe.", legacyList(r))
		} else if r.Legacy10 == probe.LegacyUnknown || r.Legacy11 == probe.LegacyUnknown {
			b.WriteString(" One of the old-TLS probes did not finish, so this is not a promise that TLS 1.0 and 1.1 are off.")
		}
	case "C":
		fmt.Fprintf(&b, "This server accepted a post-quantum-only handshake (%s), but a Chrome-like client was given %s on %s. A normal visitor does not get post-quantum encryption. Someone recording that traffic today could read it once quantum computers arrive (\"harvest now, decrypt later\").", or(r.PQOnly.Group, "a hybrid group"), group, version)
	case "D":
		if r.BrowserFallback {
			fmt.Fprintf(&b, "The hybrid offer was dropped, so this was retried without it, the way a browser does. ")
		}
		fmt.Fprintf(&b, "The handshake was %s with %s, which is classical. Someone recording your traffic today could read it once quantum computers arrive (\"harvest now, decrypt later\").", version, group)
	default:
		if r.BrowserFallback {
			fmt.Fprintf(&b, "The hybrid offer was dropped, so this was retried without it, the way a browser does. ")
		}
		fmt.Fprintf(&b, "The best handshake we completed was %s with %s. That is not post-quantum. Someone recording your traffic today could read it once quantum computers arrive (\"harvest now, decrypt later\").", version, group)
	}
	if note := certNote(r.CertSignature); note != "" {
		b.WriteByte(' ')
		b.WriteString(note)
	}
	return b.String()
}

func certNote(sig string) string {
	if sig == "" {
		return ""
	}
	if pqSig(sig) {
		return "The certificate signature is " + sig + ", which is post-quantum. That is rare."
	}
	return "The certificate signature is " + sig + ", which is classical. Almost every site is in the same spot. A classical certificate does not by itself let someone decrypt recorded traffic. The harvest-now risk is the key exchange."
}

func pqSig(sig string) bool {
	s := strings.ToUpper(sig)
	for _, mark := range []string{"ML-DSA", "SLH-DSA", "DILITHIUM", "SPHINCS", "FN-DSA", "FALCON"} {
		if strings.Contains(s, mark) {
			return true
		}
	}
	return false
}

func scope(r probe.Result) string {
	where := "One edge, port 443, key exchange only."
	if r.IP != "" {
		where = "One IP (" + r.IP + "), one edge, port 443, key exchange only."
	}
	return where + " Not a security audit. Another city, an app, or mail can differ. The browser-like offer is X25519MLKEM768, X25519, P-256, and P-384 with ALPN h2. If that offer is dropped, it is retried once without the hybrid. It is not a byte-for-byte Chrome ClientHello."
}

func legacyList(r probe.Result) string {
	var parts []string
	if r.Legacy10 == probe.LegacyAccepted {
		parts = append(parts, "TLS 1.0")
	}
	if r.Legacy11 == probe.LegacyAccepted {
		parts = append(parts, "TLS 1.1")
	}
	if len(parts) == 0 {
		return "legacy TLS"
	}
	return strings.Join(parts, " and ")
}

func or(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
