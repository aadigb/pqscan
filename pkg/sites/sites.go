// Package sites grades a name by probing the apex, www, known login hosts,
// and a host an HTTPS redirect points at. The grade is the best host that
// finished. A timeout is unreachable, not a no.
package sites

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/aadigb/pqscan/pkg/grade"
	"github.com/aadigb/pqscan/pkg/probe"
	"github.com/aadigb/pqscan/pkg/safety"
)

// Job is one hostname to probe.
type Job struct {
	Host string
	Role string
}

// Candidates is apex, www.apex, and any extra public names, with duplicates dropped.
// raw may be a URL. A name that is not public returns a nil list.
func Candidates(raw string, also []string) (apex string, jobs []Job, blocked probe.Result) {
	host, err := safety.Normalize(raw)
	if err != nil {
		return "", nil, probe.Result{Host: strings.TrimSpace(raw), Status: probe.StatusBlocked, Error: err.Error(), CheckedAt: time.Now().UTC()}
	}
	apex = Apex(host)
	seen := map[string]bool{}
	add := func(h, role string) {
		n, err := safety.Normalize(h)
		if err != nil || seen[n] {
			return
		}
		seen[n] = true
		jobs = append(jobs, Job{Host: n, Role: role})
	}
	add(apex, "apex")
	add("www."+apex, "www")
	for _, extra := range also {
		add(extra, "login")
	}
	return apex, jobs, probe.Result{}
}

// Apex strips a single leading www.
func Apex(host string) string {
	return strings.TrimPrefix(host, "www.")
}

// Scan probes every candidate, follows one redirect from each finished host,
// and returns the site grade. The result's Host is the apex.
func Scan(ctx context.Context, c *probe.Checker, raw string, also []string) probe.Result {
	apex, jobs, blocked := Candidates(raw, also)
	if blocked.Status != "" {
		return blocked
	}
	if c == nil {
		c = probe.NewChecker()
	}
	found := probeAll(ctx, c, jobs)
	extra := map[string]bool{}
	for _, job := range jobs {
		extra[job.Host] = true
	}
	var more []Job
	for _, line := range found {
		if line.res.Status != probe.StatusOK {
			continue
		}
		next := FollowRedirect(ctx, line.res.Host)
		if next == "" || extra[next] {
			continue
		}
		extra[next] = true
		more = append(more, Job{Host: next, Role: "redirect"})
	}
	if len(more) > 0 {
		found = append(found, probeAll(ctx, c, more)...)
	}
	return Finish(apex, found)
}

type probed struct {
	job Job
	res probe.Result
}

func probeAll(ctx context.Context, c *probe.Checker, jobs []Job) []probed {
	out := make([]probed, len(jobs))
	var wg sync.WaitGroup
	for i, job := range jobs {
		wg.Add(1)
		go func(i int, job Job) {
			defer wg.Done()
			res := grade.Apply(c.Check(ctx, job.Host))
			out[i] = probed{job: job, res: res}
		}(i, job)
	}
	wg.Wait()
	return out
}

// Finish picks the best finished host. Every probed host is listed.
// If none finished, the site is unreachable and has no grade.
func Finish(apex string, found []probed) probe.Result {
	lines := make([]probe.HostLine, 0, len(found))
	var best *probed
	for i := range found {
		p := &found[i]
		lines = append(lines, probe.HostLine{
			Host: p.res.Host, Role: p.job.Role, Status: p.res.Status,
			QuantumSafe: p.res.Status == probe.StatusOK && p.res.QuantumSafe,
			Grade:       p.res.Grade, TLSVersion: p.res.Browser.TLSVersion, Group: p.res.Browser.Group,
			Error: p.res.Error,
		})
		if p.res.Status != probe.StatusOK {
			continue
		}
		if best == nil || better(p.res, best.res) {
			best = p
		}
	}
	var out probe.Result
	if best == nil {
		out = probe.Result{
			Host: apex, Status: probe.StatusError, CheckedAt: time.Now().UTC(),
			Error: "Unreachable. No host we tried finished a handshake, so this is not a no.",
		}
	} else {
		out = best.res
		out.Host = apex
		out.CheckedHost = best.res.Host
	}
	out.Host = apex
	out.Hosts = lines
	return out
}

// better reports whether a is a better finished grade than b.
func better(a, b probe.Result) bool {
	return rank(a) > rank(b)
}

func rank(r probe.Result) int {
	if r.Status != probe.StatusOK {
		return -1
	}
	switch r.Grade {
	case "A":
		return 5
	case "B":
		return 4
	case "C":
		return 3
	case "D":
		return 2
	case "F":
		return 1
	default:
		return 0
	}
}

// Summary is the one-line breakdown for the table.
func Summary(lines []probe.HostLine) string {
	if len(lines) == 0 {
		return ""
	}
	parts := make([]string, 0, len(lines))
	for _, line := range lines {
		switch {
		case line.Status != probe.StatusOK:
			parts = append(parts, line.Host+" unreachable")
		case line.QuantumSafe:
			g := line.Group
			if g == "" {
				g = "hybrid"
			}
			parts = append(parts, line.Host+" hybrid "+g)
		default:
			g := line.Group
			if g == "" {
				g = "classical"
			}
			parts = append(parts, line.Host+" no "+g)
		}
	}
	return strings.Join(parts, " · ")
}

// FollowRedirect reads the first HTTPS redirect and returns the next public host.
// An error or a redirect that stays on the same host returns empty.
func FollowRedirect(ctx context.Context, host string) string {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	current := host
	for hop := 0; hop < 3; hop++ {
		next, err := oneRedirect(ctx, current)
		if err != nil || next == "" || next == current {
			if hop == 0 {
				return ""
			}
			return current
		}
		if next == host {
			return ""
		}
		current = next
	}
	if current == host {
		return ""
	}
	return current
}

func oneRedirect(ctx context.Context, host string) (string, error) {
	var d net.Dialer
	client := &http.Client{
		Timeout: 4 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				h, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				if port != "443" {
					return nil, errors.New("port")
				}
				ips, err := safety.Resolve(ctx, nil, h)
				if err != nil {
					return nil, err
				}
				ip := safety.Pin(ips)
				if ip == nil || !safety.IsPublic(ip) {
					return nil, safety.ErrPublicOnly
				}
				return d.DialContext(ctx, network, net.JoinHostPort(ip.String(), "443"))
			},
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "pqscan/1.0 (+https://github.com/aadigb/pqscan)")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", nil
	}
	return nextHost(host, loc)
}

// nextHost pulls a public hostname out of a redirect Location.
func nextHost(from, location string) (string, error) {
	u, err := url.Parse(location)
	if err != nil {
		return "", err
	}
	if u.Host == "" {
		return "", nil
	}
	if u.Scheme != "" && u.Scheme != "https" {
		return "", nil
	}
	host, err := safety.Normalize(u.Host)
	if err != nil {
		return "", err
	}
	if host == from {
		return "", nil
	}
	return host, nil
}
