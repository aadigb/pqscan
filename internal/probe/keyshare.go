package probe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
)

// hrrRandom is the ServerHello.random value that means HelloRetryRequest.
// RFC 8446 section 4.1.3.
var hrrRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// peekKeyShare sends one ClientHello that advertises the hybrid groups but
// puts only an X25519 share in key_share. The note is empty when the flight
// cannot be parsed. It never invents a preference.
func (c *Checker) peekKeyShare(ctx context.Context, addr, serverName string) string {
	dial := c.Dial
	if dial == nil {
		dial = c.dialPublic
	}
	raw, err := dial(ctx, "tcp", addr)
	if err != nil {
		return ""
	}
	defer raw.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}
	hello, err := clientHelloX25519Share(serverName)
	if err != nil {
		return ""
	}
	if _, err := raw.Write(hello); err != nil {
		return ""
	}
	flight, err := readRecord(raw)
	if err != nil || len(flight) < 4 || flight[0] != 2 {
		return ""
	}
	group, retry, ok := parseServerHello(flight)
	if !ok {
		return ""
	}
	name := groupName(group)
	if retry {
		if name == "" {
			return "Advertised the hybrid groups but sent only an X25519 key share. The server answered with HelloRetryRequest."
		}
		return "Advertised the hybrid groups but sent only an X25519 key share. The server sent HelloRetryRequest and asked for " + name + "."
	}
	if name == "" {
		return "Advertised the hybrid groups but sent only an X25519 key share. The server selected a group without HelloRetryRequest."
	}
	return "Advertised the hybrid groups but sent only an X25519 key share. The server selected " + name + " without HelloRetryRequest."
}

func clientHelloX25519Share(serverName string) ([]byte, error) {
	share := make([]byte, 32)
	rnd := make([]byte, 32)
	sid := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, share); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, rnd); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, sid); err != nil {
		return nil, err
	}
	ext := buildExtensions(serverName, share)
	body := make([]byte, 0, 256+len(ext))
	body = append(body, 0x03, 0x03)
	body = append(body, rnd...)
	body = append(body, byte(len(sid)))
	body = append(body, sid...)
	ciphers := []byte{0x13, 0x01, 0x13, 0x02, 0x13, 0x03}
	body = append(body, 0x00, byte(len(ciphers)))
	body = append(body, ciphers...)
	body = append(body, 0x01, 0x00)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	hs := make([]byte, 0, 4+len(body))
	hs = append(hs, 1)
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)
	rec := make([]byte, 0, 5+len(hs))
	rec = append(rec, 22, 0x03, 0x01)
	rec = append(rec, byte(len(hs)>>8), byte(len(hs)))
	rec = append(rec, hs...)
	return rec, nil
}

func buildExtensions(serverName string, x25519 []byte) []byte {
	var ext []byte
	ext = append(ext, extension(0, serverNameExt(serverName))...)
	ext = append(ext, extension(10, supportedGroupsExt())...)
	ext = append(ext, extension(13, sigAlgsExt())...)
	ext = append(ext, extension(43, []byte{0x02, 0x03, 0x04})...)
	ext = append(ext, extension(51, keyShareExt(x25519))...)
	return ext
}

func extension(id uint16, data []byte) []byte {
	out := []byte{byte(id >> 8), byte(id), byte(len(data) >> 8), byte(len(data))}
	return append(out, data...)
}

func serverNameExt(name string) []byte {
	host := []byte(name)
	listLen := 1 + 2 + len(host)
	out := []byte{byte(listLen >> 8), byte(listLen), 0, byte(len(host) >> 8), byte(len(host))}
	return append(out, host...)
}

func supportedGroupsExt() []byte {
	groups := []uint16{4588, 29, 23, 24}
	body := []byte{0x00, byte(len(groups) * 2)}
	for _, g := range groups {
		body = append(body, byte(g>>8), byte(g))
	}
	return body
}

func sigAlgsExt() []byte {
	algs := []byte{0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01}
	return append([]byte{0x00, byte(len(algs))}, algs...)
}

func keyShareExt(share []byte) []byte {
	entryLen := 2 + 2 + len(share)
	out := []byte{byte(entryLen >> 8), byte(entryLen), 0x00, 29, byte(len(share) >> 8), byte(len(share))}
	return append(out, share...)
}

func readRecord(r io.Reader) ([]byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	if hdr[0] != 22 {
		return nil, io.ErrUnexpectedEOF
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	if n < 4 || n > 1<<16 {
		return nil, io.ErrUnexpectedEOF
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	if body[0] != 2 {
		return nil, io.ErrUnexpectedEOF
	}
	hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	if 4+hsLen > len(body) {
		return nil, io.ErrUnexpectedEOF
	}
	return body[:4+hsLen], nil
}

func parseServerHello(hs []byte) (group uint16, retry bool, ok bool) {
	if len(hs) < 4+2+32+1 {
		return 0, false, false
	}
	p := hs[4:]
	if len(p) < 2+32+1 {
		return 0, false, false
	}
	p = p[2:]
	rnd := p[:32]
	retry = bytesEqual(rnd, hrrRandom)
	p = p[32:]
	sidLen := int(p[0])
	if 1+sidLen >= len(p) {
		return 0, retry, false
	}
	p = p[1+sidLen:]
	if len(p) < 2+1 {
		return 0, retry, false
	}
	p = p[2:]
	comp := int(p[0])
	if 1+comp > len(p) {
		return 0, retry, false
	}
	p = p[1+comp:]
	if len(p) < 2 {
		return 0, retry, true
	}
	extLen := int(p[0])<<8 | int(p[1])
	p = p[2:]
	if extLen > len(p) {
		return 0, retry, false
	}
	p = p[:extLen]
	for len(p) >= 4 {
		id := binary.BigEndian.Uint16(p[:2])
		n := int(binary.BigEndian.Uint16(p[2:4]))
		p = p[4:]
		if n > len(p) {
			return 0, retry, false
		}
		data := p[:n]
		p = p[n:]
		if id == 51 && len(data) >= 2 {
			return binary.BigEndian.Uint16(data[:2]), retry, true
		}
	}
	return 0, retry, true
}

func groupName(id uint16) string {
	switch id {
	case 4588:
		return "X25519MLKEM768"
	case 4587:
		return "SecP256r1MLKEM768"
	case 4589:
		return "SecP384r1MLKEM1024"
	case 29:
		return "X25519"
	case 23:
		return "P-256"
	case 24:
		return "P-384"
	default:
		if id == 0 {
			return ""
		}
		return ""
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
