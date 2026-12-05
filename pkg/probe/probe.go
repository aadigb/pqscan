// Package probe performs real TLS handshakes and records what was negotiated.
//
// Two offers:
//
//   - Browser-like: X25519MLKEM768, X25519, P-256, and P-384, with ALPN h2.
//     Go sends a key share for its most-preferred group. Among these, that is
//     X25519MLKEM768, plus the X25519 fallback share because X25519 is also
//     enabled. That is the hybrid Chrome has shipped since late 2024. It is
//     not a byte-for-byte Chrome ClientHello.
//
//   - PQ-only: X25519MLKEM768, SecP256r1MLKEM768, and SecP384r1MLKEM1024.
//     X25519 is not enabled, so the separate X25519 share is not sent and the
//     server has to pick a hybrid group.
//
// Legacy TLS 1.0 and 1.1 are separate handshakes with Go's default TLS 1.0
// cipher suites. Export ciphers and RC4 are not offered.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/aadigb/pqscan/pkg/safety"
)

const (
	StatusOK      = "ok"
	StatusError   = "error"
	StatusBlocked = "blocked"

	LegacyAccepted = "accepted"
	LegacyRejected = "rejected"
	LegacyUnknown  = "unknown"
)

// BrowserCurves is the Chrome-like offer.
var BrowserCurves = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.X25519,
	tls.CurveP256,
	tls.CurveP384,
}

// PQCurves is the post-quantum-only offer.
var PQCurves = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
}

// Outcome is one handshake.
type Outcome struct {
	OK         bool   `json:"ok"`
	TLSVersion string `json:"tls_version,omitempty"`
	Group      string `json:"group,omitempty"`
	GroupPQ    bool   `json:"group_pq"`
	Cipher     string `json:"cipher,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Result is everything the site is willing to say about one hostname.
type Result struct {
	Host            string     `json:"host"`
	Name            string     `json:"name,omitempty"`
	Short           string     `json:"short,omitempty"`
	Category        string     `json:"category,omitempty"`
	X               string     `json:"x,omitempty"`
	NewsQuery       string     `json:"news_query,omitempty"`
	Status          string     `json:"status"`
	Error           string     `json:"error,omitempty"`
	CheckedAt       time.Time  `json:"checked_at"`
	IP              string     `json:"ip,omitempty"`
	QuantumSafe     bool       `json:"quantum_safe"`
	Grade           string     `json:"grade,omitempty"`
	Verdict         string     `json:"verdict,omitempty"`
	Plain           string     `json:"plain,omitempty"`
	Scope           string     `json:"scope,omitempty"`
	Browser         Outcome    `json:"browser"`
	BrowserFallback bool       `json:"browser_fallback,omitempty"`
	PQOnly          Outcome    `json:"pq_only"`
	GroupsAccepted  []string   `json:"groups_accepted,omitempty"`
	KeyShareNote    string     `json:"key_share_note,omitempty"`
	Legacy10        string     `json:"legacy_tls10,omitempty"`
	Legacy11        string     `json:"legacy_tls11,omitempty"`
	CertSignature   string     `json:"cert_signature,omitempty"`
	CertPublicKey   string     `json:"cert_public_key,omitempty"`
	CertNote        string     `json:"cert_note,omitempty"`
	Chain           []CertFact `json:"chain,omitempty"`
	// CheckedHost is the hostname the grade came from when several names were probed.
	CheckedHost string `json:"checked_host,omitempty"`
	// Hosts is every name probed for this site. Empty on a single-host result.
	Hosts []HostLine `json:"hosts,omitempty"`
}

// HostLine is one hostname tried while grading a site.
// A timeout stays status "error". It is not a quantum-safe no.
type HostLine struct {
	Host        string `json:"host"`
	Role        string `json:"role"`
	Status      string `json:"status"`
	QuantumSafe bool   `json:"quantum_safe"`
	Grade       string `json:"grade,omitempty"`
	TLSVersion  string `json:"tls_version,omitempty"`
	Group       string `json:"group,omitempty"`
	Error       string `json:"error,omitempty"`
}

// IsHybridPQ reports whether id is one of the three hybrid groups this
// program treats as a quantum-safe key exchange.
func IsHybridPQ(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	default:
		return false
	}
}

// Checker dials real servers. Tests replace Resolver and Dial.
type Checker struct {
	Resolver   safety.Resolver
	Dial       func(ctx context.Context, network, addr string) (net.Conn, error)
	Timeout    time.Duration
	SkipVerify bool
	Now        func() time.Time
}

// NewChecker is the production checker.
func NewChecker() *Checker {
	return &Checker{Timeout: 12 * time.Second, Now: time.Now}
}

// Check resolves host, refuses anything that is not a public hostname, and
// handshakes the pinned address.
func (c *Checker) Check(ctx context.Context, raw string) Result {
	host, ip, res := c.prepare(ctx, raw)
	if res.Status != "" {
		return res
	}
	out := c.probe(ctx, host, net.JoinHostPort(ip.String(), "443"), c.SkipVerify)
	out.IP = ip.String()
	return out
}

// CheckAddr is for tests that already have a listener. It skips DNS.
func (c *Checker) CheckAddr(ctx context.Context, host, addr string) Result {
	return c.probe(ctx, host, addr, true)
}

// Quick is the browser-like handshake only, used for the top-site counter.
func (c *Checker) Quick(ctx context.Context, raw string) Result {
	host, ip, res := c.prepare(ctx, raw)
	if res.Status != "" {
		return res
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, _, rawErr := c.handshake(ctx, net.JoinHostPort(ip.String(), "443"), browserConfig(host, c.SkipVerify))
	fallback := false
	if !out.OK && retryClassical(rawErr) {
		classic, _, _ := c.handshake(ctx, net.JoinHostPort(ip.String(), "443"), classicalConfig(host, c.SkipVerify))
		if classic.OK {
			out = classic
			fallback = true
		}
	}
	res = Result{
		Host: host, CheckedAt: c.now(), IP: ip.String(), Browser: out, BrowserFallback: fallback,
	}
	if !out.OK {
		res.Status = StatusError
		res.Error = out.Error
		return res
	}
	res.Status = StatusOK
	res.QuantumSafe = out.GroupPQ
	return res
}

func (c *Checker) prepare(ctx context.Context, raw string) (string, net.IP, Result) {
	host, err := safety.Normalize(raw)
	if err != nil {
		return "", nil, Result{Host: strings.TrimSpace(raw), Status: StatusBlocked, Error: err.Error(), CheckedAt: c.now()}
	}
	ips, err := safety.Resolve(ctx, c.Resolver, host)
	if err != nil {
		status := StatusError
		if errors.Is(err, safety.ErrPublicOnly) {
			status = StatusBlocked
		}
		return host, nil, Result{Host: host, Status: status, Error: err.Error(), CheckedAt: c.now()}
	}
	ip := safety.Pin(ips)
	if ip == nil || !safety.IsPublic(ip) {
		return host, nil, Result{Host: host, Status: StatusBlocked, Error: safety.ErrPublicOnly.Error(), CheckedAt: c.now()}
	}
	return host, ip, Result{}
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c *Checker) probe(ctx context.Context, host, addr string, forceSkip bool) Result {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	skip := c.SkipVerify || forceSkip
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "443")
	}

	var browser, pq Outcome
	var leaf *x509.Certificate
	var chain []*x509.Certificate
	var browserErr error
	var leg10, leg11 string
	done := make(chan struct{}, 4)
	go func() {
		browser, chain, browserErr = c.handshake(ctx, addr, browserConfig(host, skip))
		if len(chain) > 0 {
			leaf = chain[0]
		}
		done <- struct{}{}
	}()
	go func() {
		pq, _, _ = c.handshake(ctx, addr, pqConfig(host, skip))
		done <- struct{}{}
	}()
	go func() {
		_, err := c.dialTLS(ctx, addr, legacyConfig(host, skip, tls.VersionTLS10))
		leg10 = legacyStatus(err)
		done <- struct{}{}
	}()
	go func() {
		_, err := c.dialTLS(ctx, addr, legacyConfig(host, skip, tls.VersionTLS11))
		leg11 = legacyStatus(err)
		done <- struct{}{}
	}()
	for i := 0; i < 4; i++ {
		<-done
	}
	fallback := false
	if !browser.OK && retryClassical(browserErr) {
		classic, classicChain, _ := c.handshake(ctx, addr, classicalConfig(host, skip))
		if classic.OK {
			browser = classic
			if len(classicChain) > 0 {
				leaf = classicChain[0]
				chain = classicChain
			}
			fallback = true
		}
	}

	res := Result{
		Host:            host,
		Status:          StatusOK,
		CheckedAt:       c.now(),
		Browser:         browser,
		BrowserFallback: fallback,
		PQOnly:          pq,
		Legacy10:        leg10,
		Legacy11:        leg11,
	}
	if leaf != nil {
		res.CertSignature = leaf.SignatureAlgorithm.String()
		res.CertPublicKey = leaf.PublicKeyAlgorithm.String()
	}
	res.Chain = DescribeChain(chain)
	if !browser.OK {
		res.Status = StatusError
		if browser.Error != "" {
			res.Error = browser.Error
		} else {
			res.Error = "The handshake failed."
		}
		return res
	}
	// Extra measurements only after a normal handshake worked, so a dead host
	// is not probed seven more times. Failures here are omitted, not guessed.
	for _, id := range PQCurves {
		out, _, _ := c.handshake(ctx, addr, singleGroupConfig(host, skip, id))
		if out.OK && out.GroupPQ {
			res.GroupsAccepted = append(res.GroupsAccepted, out.Group)
		}
	}
	res.KeyShareNote = c.peekKeyShare(ctx, addr, host)
	return res
}

func singleGroupConfig(host string, skip bool, id tls.CurveID) *tls.Config {
	return &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{id},
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: skip,
	}
}

func browserConfig(host string, skip bool) *tls.Config {
	return &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   append([]tls.CurveID(nil), BrowserCurves...),
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: skip,
	}
}

func pqConfig(host string, skip bool) *tls.Config {
	return &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   append([]tls.CurveID(nil), PQCurves...),
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: skip,
	}
}

func classicalConfig(host string, skip bool) *tls.Config {
	return &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: skip,
	}
}

func legacyConfig(host string, skip bool, version uint16) *tls.Config {
	return &tls.Config{
		ServerName:         host,
		MinVersion:         version,
		MaxVersion:         version,
		CurvePreferences:   []tls.CurveID{tls.CurveP256, tls.CurveP384},
		InsecureSkipVerify: skip,
	}
}

func (c *Checker) handshake(ctx context.Context, addr string, cfg *tls.Config) (Outcome, []*x509.Certificate, error) {
	state, err := c.dialTLS(ctx, addr, cfg)
	if err != nil {
		return Outcome{Error: cleanErr(err)}, nil, err
	}
	return Outcome{
		OK:         true,
		TLSVersion: tls.VersionName(state.Version),
		Group:      state.CurveID.String(),
		GroupPQ:    IsHybridPQ(state.CurveID),
		Cipher:     tls.CipherSuiteName(state.CipherSuite),
	}, state.PeerCertificates, nil
}

// Version reports whether host accepts one TLS version. It does not guess.
func (c *Checker) Version(ctx context.Context, raw string, version uint16) string {
	host, ip, res := c.prepare(ctx, raw)
	if res.Status != "" {
		if res.Status == StatusBlocked {
			return LegacyUnknown
		}
		return LegacyUnknown
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := c.dialTLS(ctx, net.JoinHostPort(ip.String(), "443"), legacyConfig(host, c.SkipVerify, version))
	return legacyStatus(err)
}

// retryClassical is the browser fallback: if the hybrid ClientHello is dropped
// on the floor, try again without it. Timeouts and certificate failures are
// not retried.
func retryClassical(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	if strings.Contains(err.Error(), "certificate") {
		return false
	}
	return true
}

func (c *Checker) dialTLS(ctx context.Context, addr string, cfg *tls.Config) (tls.ConnectionState, error) {
	dial := c.Dial
	if dial == nil {
		dial = c.dialPublic
	}
	raw, err := dial(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}
	conn := tls.Client(raw, cfg)
	err = conn.HandshakeContext(ctx)
	state := conn.ConnectionState()
	_ = conn.Close()
	if err != nil {
		return tls.ConnectionState{}, err
	}
	return state, nil
}

func (c *Checker) dialPublic(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, errors.New("bad address")
	}
	ip := net.ParseIP(host)
	if ip == nil || !safety.IsPublic(ip) {
		return nil, errors.New("refusing non-public address")
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func legacyStatus(err error) string {
	if err == nil {
		return LegacyAccepted
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return LegacyUnknown
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return LegacyUnknown
	}
	return LegacyRejected
}

func cleanErr(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "The handshake timed out. The server may be slow, or this network can't reach it."
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "The handshake timed out. The server may be slow, or this network can't reach it."
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "certificate"):
		return "The certificate was not trusted."
	case strings.Contains(msg, "handshake failure"), strings.Contains(msg, "protocol version"):
		return "The server rejected the handshake."
	case strings.Contains(msg, "no such host"):
		return "No DNS record for that name."
	default:
		return "The connection failed."
	}
}
