// Package grade turns a finished handshake into a letter and a plain sentence.
// It does not open connections and it does not call a model.
package grade

import (
	"fmt"
	"strings"

	"github.com/aadigb/pqscan/pkg/probe"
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
	if r.CheckedHost != "" && r.CheckedHost != r.Host {
		r.Plain += " Graded on " + r.CheckedHost + ", the best host that finished."
	}
	r.Scope = scope(r)
	return r
}

// Means is the plain line for a person reading the grade.
func Means(r probe.Result) string {
	if r.Status != probe.StatusOK {
		return "We could not finish a handshake, so there is no grade. That is not a no, and it does not mean the site is safe."
	}
	switch r.Grade {
	case "A", "B":
		return "A normal browser got a hybrid key exchange on the host we graded. A recording of that visit does not hand a future quantum computer the session key."
	case "C":
		return "This server can do a hybrid, but a normal browser was given the older key exchange. That visit can still be recorded and unlocked later."
	default:
		return "The connection we graded still uses classical key exchange. Someone can record it now and unlock it later if a large enough quantum computer is built. It does not mean the site is hacked today, or that your password is weak."
	}
}

// Fix is the short note for the person who runs the site, when the grade is not a hybrid.
func Fix(r probe.Result) string {
	if r.Status != probe.StatusOK || r.QuantumSafe {
		return ""
	}
	return "Turn on the hybrid named X25519MLKEM768 where visitors actually connect. It is a setting on the CDN or the server, not a new certificate. Then check the hostname again."
}

func plain(r probe.Result) string {
	group := or(r.Browser.Group, "an unnamed group")
	version := or(r.Browser.TLSVersion, "an unknown TLS version")
	var b strings.Builder
	switch r.Grade {
	case "A", "B":
		fmt.Fprintf(&b, "A Chrome-like client negotiated %s on TLS 1.3. That key exchange is a hybrid post-quantum group.", group)
		if r.Grade == "B" {
			fmt.Fprintf(&b, " This edge still accepted %s. A current browser will not use that. An old client would, and that older handshake is not post-quantum.", legacyList(r))
		} else if r.Legacy10 == probe.LegacyUnknown || r.Legacy11 == probe.LegacyUnknown {
			b.WriteString(" One of the old-TLS probes did not finish, so this is not a promise that TLS 1.0 and 1.1 are off.")
		}
	case "C":
		fmt.Fprintf(&b, "This server accepted a post-quantum-only handshake (%s), but a Chrome-like client was given %s on %s. A normal visitor did not get a hybrid on this edge. Traffic from that visit could be decrypted later if a large enough quantum computer is ever built.", or(r.PQOnly.Group, "a hybrid group"), group, version)
	case "D":
		if r.BrowserFallback {
			fmt.Fprintf(&b, "The hybrid offer was dropped, so this was retried without it, the way a browser does. ")
		}
		fmt.Fprintf(&b, "The handshake was %s with %s, which is classical. Traffic recorded from this visit could be decrypted later if a large enough quantum computer is ever built.", version, group)
	default:
		if r.BrowserFallback {
			fmt.Fprintf(&b, "The hybrid offer was dropped, so this was retried without it, the way a browser does. ")
		}
		fmt.Fprintf(&b, "The best handshake we completed was %s with %s. That is not a hybrid post-quantum group. Traffic recorded from this visit could be decrypted later if a large enough quantum computer is ever built.", version, group)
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
	return "The certificate signature is " + sig + ", which is classical. Almost every site is in the same spot. A classical certificate does not by itself decrypt recorded traffic. The part a future quantum computer would attack is the key exchange."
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
	return where + " Checked from one network location. Another edge, city, or app can differ. Not a security audit. The browser-like offer is X25519MLKEM768, X25519, P-256, and P-384 with ALPN h2. If that offer is dropped, it is retried once without the hybrid. It is not a byte-for-byte Chrome ClientHello."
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
