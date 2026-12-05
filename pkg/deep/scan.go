package deep

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aadigb/pqscan/pkg/probe"
	"github.com/aadigb/pqscan/pkg/safety"
)

// Report is one deep scan. Empty sections mean that check did not finish.
// They are not filled in.
type Report struct {
	Host        string           `json:"host"`
	CheckedAt   time.Time        `json:"checked_at"`
	KeyExchange string           `json:"key_exchange"`
	Group       string           `json:"group,omitempty"`
	Hybrid      bool             `json:"hybrid"`
	Chain       []probe.CertFact `json:"chain,omitempty"`
	ChainNote   string           `json:"chain_note,omitempty"`
	TLS10       string           `json:"tls10,omitempty"`
	TLS11       string           `json:"tls11,omitempty"`
	TLS12       string           `json:"tls12,omitempty"`
	TLS13       string           `json:"tls13,omitempty"`
	Cipher      string           `json:"cipher,omitempty"`
	CipherNote  string           `json:"cipher_note,omitempty"`
	Related     []probe.HostLine `json:"related,omitempty"`
	RelatedNote string           `json:"related_note,omitempty"`
	CTNote      string           `json:"ct_note,omitempty"`
	MX          []MXResult       `json:"mx,omitempty"`
	MXNote      string           `json:"mx_note,omitempty"`
	DNSSEC      DNSSEC           `json:"dnssec"`
	Letter      string           `json:"letter"`
	Score       int              `json:"score"`
	GradeNote   string           `json:"grade_note"`
	PublicNote  string           `json:"public_note"`
}

// MXResult is one mail host. A blocked port is not a grade.
type MXResult struct {
	Host   string `json:"host"`
	Status string `json:"status"`
	Group  string `json:"group,omitempty"`
	Hybrid bool   `json:"hybrid"`
	Key    string `json:"key,omitempty"`
	Sig    string `json:"signature,omitempty"`
	Error  string `json:"error,omitempty"`
}

const publicNote = "Internal encryption, databases, hardware security modules, and links behind the firewall cannot be seen from here. This scan covers only what is public: the website handshake, the certificate the server sends, other public names, mail servers that answer, and DNSSEC."

// Scan runs the deeper checks in parallel. apex is the site name. graded is
// the host the key-exchange grade came from, when that is a different name.
// The basic result can already be on the page; this does not replace it.
func Scan(ctx context.Context, c *probe.Checker, apex, graded string) Report {
	if graded == "" {
		graded = apex
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if c == nil {
		c = probe.NewChecker()
	}
	local := *c
	local.Timeout = 6 * time.Second
	c = &local
	rep := Report{
		Host: apex, CheckedAt: time.Now().UTC(),
		GradeNote:  "The overall grade weighs the key exchange most (60 points), then the certificates (25), then the protocol and the other public names (15).",
		PublicNote: publicNote,
	}
	var wg sync.WaitGroup
	var base probe.Result
	var ctNote string
	wg.Add(5)
	go func() {
		defer wg.Done()
		base = c.Check(ctx, graded)
	}()
	go func() {
		defer wg.Done()
		names, err := ctNamesOf(ctx, apex)
		if err != nil {
			ctNote = "The certificate-transparency lookup did not answer. The common names were still tried."
		} else if len(names) == 0 {
			ctNote = "Certificate transparency returned no extra names."
		}
		rep.Related = scanRelated(ctx, c, RelatedNames(apex, names, 8))
	}()
	go func() {
		defer wg.Done()
		rep.DNSSEC = LookupDNSSEC(ctx, apex)
	}()
	go func() {
		defer wg.Done()
		rep.MX, rep.MXNote = scanMX(ctx, c, apex)
	}()
	go func() {
		defer wg.Done()
		rep.TLS12 = c.Version(ctx, graded, tls.VersionTLS12)
	}()
	wg.Wait()

	rep.Group = base.Browser.Group
	rep.Hybrid = base.Browser.OK && base.Browser.GroupPQ
	rep.KeyExchange = HNDL(rep.Hybrid, rep.Group)
	if graded != apex && rep.Group != "" {
		rep.KeyExchange += " Measured on " + graded + "."
	}
	rep.Chain = base.Chain
	seen := len(base.Chain) > 0
	pq := false
	for _, cert := range base.Chain {
		if !cert.QuantumVulnerable && (strings.Contains(strings.ToUpper(cert.PublicKey), "ML-DSA") || strings.Contains(strings.ToUpper(cert.Signature), "ML-DSA")) {
			pq = true
		}
		if !cert.QuantumVulnerable && cert.PublicKey != "" && cert.PublicKey != "unknown" {
			pq = true
		}
	}
	rep.ChainNote = CertNote(seen, pq)
	if seen && !hasRoot(base.Chain) {
		if rep.ChainNote != "" {
			rep.ChainNote += " "
		}
		rep.ChainNote += "The server did not send a self-signed root. The root lives in the browser's trust store, so it is not invented here."
	}
	rep.Cipher = base.Browser.Cipher
	rep.CipherNote = CipherNote(base.Browser.Cipher)
	rep.TLS10 = base.Legacy10
	rep.TLS11 = base.Legacy11
	if base.Browser.OK && base.Browser.TLSVersion == "TLS 1.3" {
		rep.TLS13 = probe.LegacyAccepted
	} else if base.Browser.OK && base.Browser.TLSVersion == "TLS 1.2" {
		rep.TLS12 = probe.LegacyAccepted
		rep.TLS13 = c.Version(ctx, graded, tls.VersionTLS13)
	} else {
		rep.TLS13 = unknownIfEmpty(rep.TLS13)
	}
	if rep.TLS12 == "" {
		rep.TLS12 = c.Version(ctx, graded, tls.VersionTLS12)
	}
	rep.CTNote = ctNote
	rep.RelatedNote = relatedNote(rep.Related)

	otherClassical := false
	for _, line := range rep.Related {
		if line.Status == probe.StatusOK && !line.QuantumSafe {
			otherClassical = true
		}
	}
	letter, score := Overall(Input{
		HybridNegotiated: rep.Hybrid,
		HybridOnlyForced: !rep.Hybrid && base.PQOnly.OK && base.PQOnly.GroupPQ,
		Classical:        base.Status == probe.StatusOK && !rep.Hybrid,
		TLS13:            base.Browser.TLSVersion == "TLS 1.3",
		CertSeen:         seen,
		CertPQ:           pq,
		LegacyOn:         rep.TLS10 == probe.LegacyAccepted || rep.TLS11 == probe.LegacyAccepted,
		AES256:           strings.Contains(strings.ToUpper(rep.Cipher), "AES_256") || strings.Contains(strings.ToUpper(rep.Cipher), "AES-256"),
		AES128:           strings.Contains(strings.ToUpper(rep.Cipher), "AES_128") || strings.Contains(strings.ToUpper(rep.Cipher), "AES-128"),
		ChaCha:           strings.Contains(strings.ToUpper(rep.Cipher), "CHACHA"),
		OtherClassical:   otherClassical,
	})
	rep.Letter = letter
	rep.Score = score
	return rep
}

func hasRoot(chain []probe.CertFact) bool {
	for _, c := range chain {
		if c.Role == "root" {
			return true
		}
	}
	return false
}

func unknownIfEmpty(s string) string {
	if s == "" {
		return probe.LegacyUnknown
	}
	return s
}

func scanRelated(ctx context.Context, c *probe.Checker, names []string) []probe.HostLine {
	out := make([]probe.HostLine, len(names))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for i, name := range names {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, name string) {
			defer wg.Done()
			defer func() { <-sem }()
			res := c.Quick(ctx, name)
			line := probe.HostLine{Host: name, Role: "related", Status: res.Status, Error: res.Error}
			if res.Status == probe.StatusOK {
				line.QuantumSafe = res.QuantumSafe
				line.Group = res.Browser.Group
				line.TLSVersion = res.Browser.TLSVersion
			}
			out[i] = line
		}(i, name)
	}
	wg.Wait()
	return out
}

func relatedNote(lines []probe.HostLine) string {
	if len(lines) == 0 {
		return "No extra public names were tried."
	}
	finished, worst := 0, false
	for _, line := range lines {
		if line.Status != probe.StatusOK {
			continue
		}
		finished++
		if !line.QuantumSafe {
			worst = true
		}
	}
	if finished == 0 {
		return "None of the extra names finished a handshake. That is not a no."
	}
	if worst {
		return "At least one extra public name finished without a hybrid. That name is the worse case. A timeout on another name is not counted as classical."
	}
	return "Every extra name that finished negotiated a hybrid."
}

func ctNamesOf(ctx context.Context, host string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	apex := strings.TrimPrefix(host, "www.")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://crt.sh/?q=%25."+apex+"&output=json", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pqscan/1.0 (+https://github.com/aadigb/pqscan)")
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errStatus(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, err
	}
	var names []string
	for _, row := range rows {
		names = append(names, row.NameValue)
		if len(names) > 40 {
			break
		}
	}
	return names, nil
}

type statusErr int

func (e statusErr) Error() string { return "crt.sh status" }

func errStatus(code int) error { return statusErr(code) }

// MX lookup and STARTTLS. Failure to connect is reported, not graded as a no.
func scanMX(ctx context.Context, c *probe.Checker, host string) ([]MXResult, string) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	mxs, err := net.LookupMX(host)
	if err != nil || len(mxs) == 0 {
		return nil, "No mail server answered the DNS lookup, or this name has no MX record."
	}
	var out []MXResult
	limit := 2
	if len(mxs) < limit {
		limit = len(mxs)
	}
	for i := 0; i < limit; i++ {
		name := strings.TrimSuffix(mxs[i].Host, ".")
		out = append(out, startTLS(ctx, c, name))
	}
	reached := false
	for _, row := range out {
		if row.Status == "ok" {
			reached = true
		}
	}
	if !reached {
		return out, "The mail servers did not complete STARTTLS from here. Many networks block port 25. That is not a no."
	}
	return out, "STARTTLS finished for at least one mail server. The key exchange and the certificate key are what that server sent."
}

func startTLS(ctx context.Context, c *probe.Checker, host string) MXResult {
	row := MXResult{Host: host, Status: "error"}
	if _, err := safety.Normalize(host); err != nil {
		row.Error = err.Error()
		return row
	}
	ips, err := safety.Resolve(ctx, nil, host)
	if err != nil {
		row.Error = err.Error()
		return row
	}
	ip := safety.Pin(ips)
	if ip == nil {
		row.Error = "No public address."
		return row
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), "25"))
	if err != nil {
		row.Error = "Port 25 did not connect."
		return row
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	if _, err := conn.Read(buf); err != nil {
		row.Error = "The mail server sent no banner."
		return row
	}
	if _, err := conn.Write([]byte("EHLO pqscan.example\r\n")); err != nil {
		row.Error = "The mail conversation stopped."
		return row
	}
	n, err := conn.Read(buf)
	if err != nil || !strings.Contains(strings.ToUpper(string(buf[:n])), "STARTTLS") {
		row.Error = "The server did not offer STARTTLS."
		return row
	}
	if _, err := conn.Write([]byte("STARTTLS\r\n")); err != nil {
		row.Error = "STARTTLS was not accepted."
		return row
	}
	n, err = conn.Read(buf)
	if err != nil || !strings.HasPrefix(string(buf[:n]), "220") {
		row.Error = "STARTTLS was refused."
		return row
	}
	tlsConn := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		row.Error = "The mail TLS handshake failed."
		return row
	}
	state := tlsConn.ConnectionState()
	row.Status = "ok"
	row.Group = state.CurveID.String()
	row.Hybrid = probe.IsHybridPQ(state.CurveID)
	if len(state.PeerCertificates) > 0 {
		fact := probe.DescribeCert(state.PeerCertificates[0], "leaf")
		row.Key = fact.PublicKey
		row.Sig = fact.Signature
	}
	return row
}
