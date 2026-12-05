package deep

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// DNSSEC is the signing algorithm on a DS or DNSKEY record, if one came back.
type DNSSEC struct {
	Found     bool   `json:"found"`
	Algorithm string `json:"algorithm,omitempty"`
	Note      string `json:"note"`
}

// LookupDNSSEC asks 1.1.1.1 for a DS record, then a DNSKEY. A timeout or a
// missing record is reported. It is not treated as a failed grade.
func LookupDNSSEC(ctx context.Context, name string) DNSSEC {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	alg, ok, err := queryAlgo(ctx, name, 43)
	if err != nil {
		return DNSSEC{Note: "The DNSSEC lookup did not answer. That is not a grade."}
	}
	if !ok {
		alg, ok, err = queryAlgo(ctx, name, 48)
		if err != nil {
			return DNSSEC{Note: "The DNSSEC lookup did not answer. That is not a grade."}
		}
	}
	if !ok {
		return DNSSEC{Note: "No DS or DNSKEY record came back. This name may be unsigned, or the resolver did not return DNSSEC data."}
	}
	label := dnssecName(alg)
	note := label + ". "
	if dnssecVulnerable(alg) {
		note += "That signature algorithm is quantum-vulnerable. A future quantum computer could forge DNS answers signed with it."
	} else {
		note += "This algorithm is not one of the RSA or elliptic-curve DNSSEC codes."
	}
	return DNSSEC{Found: true, Algorithm: label, Note: note}
}

func queryAlgo(ctx context.Context, name string, qtype uint16) (byte, bool, error) {
	msg, err := dnsQuery(name, qtype)
	if err != nil {
		return 0, false, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", "1.1.1.1:53")
	if err != nil {
		return 0, false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(msg); err != nil {
		return 0, false, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, false, err
	}
	return parseAlgo(buf[:n], qtype)
}

func dnsQuery(name string, qtype uint16) ([]byte, error) {
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	q := encodeName(name)
	msg := make([]byte, 12+len(q)+4)
	copy(msg, id[:])
	msg[2] = 0x01 // recursion desired
	binary.BigEndian.PutUint16(msg[4:6], 1)
	copy(msg[12:], q)
	off := 12 + len(q)
	binary.BigEndian.PutUint16(msg[off:], qtype)
	binary.BigEndian.PutUint16(msg[off+2:], 1)
	return msg, nil
}

func encodeName(name string) []byte {
	var b []byte
	for _, label := range splitDots(name) {
		if label == "" {
			continue
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0)
}

func splitDots(name string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			out = append(out, name[start:i])
			start = i + 1
		}
	}
	return out
}

// parseAlgo finds the algorithm byte of the first answer of qtype.
func parseAlgo(msg []byte, qtype uint16) (byte, bool, error) {
	if len(msg) < 12 {
		return 0, false, fmt.Errorf("short dns reply")
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		next, err := skipName(msg, off)
		if err != nil {
			return 0, false, err
		}
		off = next + 4
		if off > len(msg) {
			return 0, false, fmt.Errorf("short question")
		}
	}
	for i := 0; i < an; i++ {
		next, err := skipName(msg, off)
		if err != nil {
			return 0, false, err
		}
		if next+10 > len(msg) {
			return 0, false, fmt.Errorf("short answer")
		}
		typ := binary.BigEndian.Uint16(msg[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdata := next + 10
		if rdata+rdlen > len(msg) {
			return 0, false, fmt.Errorf("short rdata")
		}
		if typ == qtype && rdlen > 0 {
			switch qtype {
			case 43: // DS: key tag (2), algorithm, digest type, digest
				if rdlen < 4 {
					return 0, false, fmt.Errorf("short DS")
				}
				return msg[rdata+2], true, nil
			case 48: // DNSKEY: flags (2), protocol, algorithm
				if rdlen < 4 {
					return 0, false, fmt.Errorf("short DNSKEY")
				}
				return msg[rdata+3], true, nil
			}
		}
		off = rdata + rdlen
	}
	return 0, false, nil
}

func skipName(msg []byte, off int) (int, error) {
	for off < len(msg) {
		n := int(msg[off])
		if n == 0 {
			return off + 1, nil
		}
		if n&0xC0 == 0xC0 {
			return off + 2, nil
		}
		off += 1 + n
	}
	return 0, fmt.Errorf("bad name")
}

func dnssecName(alg byte) string {
	switch alg {
	case 5:
		return "RSASHA1"
	case 7:
		return "RSASHA1-NSEC3-SHA1"
	case 8:
		return "RSASHA256"
	case 10:
		return "RSASHA512"
	case 13:
		return "ECDSAP256SHA256"
	case 14:
		return "ECDSAP384SHA384"
	case 15:
		return "ED25519"
	case 16:
		return "ED448"
	default:
		return fmt.Sprintf("algorithm %d", alg)
	}
}

func dnssecVulnerable(alg byte) bool {
	switch alg {
	case 5, 7, 8, 10, 13, 14, 15, 16:
		return true
	default:
		return false
	}
}
