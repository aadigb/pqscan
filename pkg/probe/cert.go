package probe

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"strings"
	"time"
)

// CertFact is one certificate from a handshake or a resolved chain.
// Fields come from the certificate bytes. Nothing here is guessed.
type CertFact struct {
	Role              string `json:"role"`
	Subject           string `json:"subject,omitempty"`
	Issuer            string `json:"issuer,omitempty"`
	PublicKey         string `json:"public_key,omitempty"`
	Signature         string `json:"signature,omitempty"`
	NotAfter          string `json:"not_after,omitempty"`
	QuantumVulnerable bool   `json:"quantum_vulnerable"`
	SelfSigned        bool   `json:"self_signed,omitempty"`
}

// DescribeChain labels each served certificate. The last self-signed
// certificate is called the root. If the server did not send one, no root
// is invented.
func DescribeChain(certs []*x509.Certificate) []CertFact {
	if len(certs) == 0 {
		return nil
	}
	out := make([]CertFact, len(certs))
	for i, cert := range certs {
		role := "intermediate"
		if i == 0 {
			role = "leaf"
		}
		self := cert.Subject.String() == cert.Issuer.String()
		if self && i == len(certs)-1 {
			role = "root"
		}
		out[i] = DescribeCert(cert, role)
	}
	return out
}

// DescribeCert reads the key, the signature, and the expiry off one certificate.
func DescribeCert(cert *x509.Certificate, role string) CertFact {
	key, vuln := keyLabel(cert)
	sig := cert.SignatureAlgorithm.String()
	return CertFact{
		Role:              role,
		Subject:           cert.Subject.String(),
		Issuer:            cert.Issuer.String(),
		PublicKey:         key,
		Signature:         sig,
		NotAfter:          cert.NotAfter.UTC().Format(time.DateOnly),
		QuantumVulnerable: vuln || sigVulnerable(sig),
		SelfSigned:        cert.Subject.String() == cert.Issuer.String(),
	}
}

func keyLabel(cert *x509.Certificate) (string, bool) {
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA-" + itoa(k.N.BitLen()), true
	case *ecdsa.PublicKey:
		name := k.Curve.Params().Name
		switch name {
		case "P-256":
			return "ECDSA P-256", true
		case "P-384":
			return "ECDSA P-384", true
		case "P-521":
			return "ECDSA P-521", true
		default:
			if name == "" {
				return "ECDSA", true
			}
			return "ECDSA " + name, true
		}
	case ed25519.PublicKey:
		return "Ed25519", true
	default:
		alg := cert.PublicKeyAlgorithm.String()
		if pqKey(alg) {
			return alg, false
		}
		if alg == "" || alg == "0" {
			return "unknown", false
		}
		return alg, true
	}
}

func sigVulnerable(sig string) bool {
	if pqKey(sig) {
		return false
	}
	s := strings.ToUpper(sig)
	return strings.Contains(s, "RSA") || strings.Contains(s, "ECDSA") || strings.Contains(s, "ED25519")
}

func pqKey(s string) bool {
	u := strings.ToUpper(s)
	for _, mark := range []string{"ML-DSA", "SLH-DSA", "DILITHIUM", "SPHINCS", "FN-DSA", "FALCON"} {
		if strings.Contains(u, mark) {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
