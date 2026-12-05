// Package deep is the scan beyond the session key: certificates, TLS
// versions, other public names, mail, and DNSSEC.
package deep

import "strings"

// Input is what Overall needs. Booleans come from a real scan.
type Input struct {
	HybridNegotiated bool
	HybridOnlyForced bool
	Classical        bool
	TLS13            bool
	CertSeen         bool
	CertPQ           bool
	LegacyOn         bool
	AES256           bool
	AES128           bool
	ChaCha           bool
	// OtherClassical is a related public name that finished and did not
	// negotiate a hybrid.
	OtherClassical bool
}

// Overall weighs the key exchange most, then certificates, then the rest.
// 60 points is the key exchange, 25 the certificates, 15 the protocol and
// the other public names. The letter is not a security audit.
func Overall(in Input) (letter string, score int) {
	ke := 0
	switch {
	case in.HybridNegotiated:
		ke = 60
	case in.HybridOnlyForced:
		ke = 35
	case in.Classical && in.TLS13:
		ke = 15
	case in.Classical:
		ke = 5
	}
	cert := 0
	if in.CertSeen && in.CertPQ {
		cert = 25
	}
	rest := 15
	if in.LegacyOn {
		rest -= 8
	}
	if in.AES128 && !in.AES256 && !in.ChaCha {
		rest -= 3
	}
	if !in.AES256 && !in.AES128 && !in.ChaCha {
		rest -= 5
	}
	if in.OtherClassical {
		rest -= 4
	}
	if rest < 0 {
		rest = 0
	}
	score = ke + cert + rest
	switch {
	case score >= 85:
		letter = "A"
	case score >= 70:
		letter = "B"
	case score >= 50:
		letter = "C"
	case score >= 25:
		letter = "D"
	default:
		letter = "F"
	}
	return letter, score
}

// CipherNote explains the negotiated cipher. An empty name means we did not
// record one.
func CipherNote(name string) string {
	u := strings.ToUpper(name)
	switch {
	case name == "":
		return ""
	case strings.Contains(u, "AES_256") || strings.Contains(u, "AES-256"):
		return "AES-256 is fine against known quantum attacks. Grover's algorithm cuts the security, and 256 bits still leaves a wide margin."
	case strings.Contains(u, "AES_128") || strings.Contains(u, "AES-128"):
		return "AES-128 is acceptable. Grover's algorithm makes it weaker than AES-256. It is not the part a quantum computer is expected to break first."
	case strings.Contains(u, "CHACHA"):
		return "ChaCha20 uses a 256-bit key. It is not the cipher a quantum computer is expected to break first."
	default:
		return "This is the cipher the handshake selected. The quantum risk that matters first is still the key exchange, not this cipher."
	}
}

// HNDL is the harvest-now-decrypt-later line for the key exchange.
func HNDL(hybrid bool, group string) string {
	if group == "" {
		group = "the group the handshake selected"
	}
	if hybrid {
		return "Harvest now, decrypt later: this visit negotiated " + group + ", a hybrid. A recording of that handshake does not hand a future quantum computer the session key."
	}
	return "Harvest now, decrypt later: this visit used " + group + ", which is classical. Someone can record the traffic now and unlock it later if a large enough quantum computer is built."
}

// CertNote is the impersonation line. It is empty when no certificate was seen.
func CertNote(seen, pq bool) string {
	if !seen {
		return ""
	}
	if pq {
		return "Impersonation / forgery: a certificate in this chain uses a post-quantum key or signature. That is rare."
	}
	return "Impersonation / forgery: RSA and elliptic-curve keys in this chain can be forged by a large enough quantum computer. A bigger RSA key only buys time against today's computers. It does not fix that."
}
