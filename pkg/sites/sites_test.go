package sites

import (
	"strings"
	"testing"
	"time"

	"github.com/aadigb/pqscan/pkg/probe"
)

func finished(host, grade, group string, safe bool) probe.Result {
	return probe.Result{
		Host: host, Status: probe.StatusOK, QuantumSafe: safe, Grade: grade,
		Browser:   probe.Outcome{OK: true, TLSVersion: "TLS 1.3", Group: group, GroupPQ: safe},
		CheckedAt: time.Now().UTC(), Plain: host + " handshake",
	}
}

func TestCandidatesIncludeWWWAndLogin(t *testing.T) {
	apex, jobs, blocked := Candidates("https://www.Chase.com/login", []string{"secure.chase.com", "chase.com"})
	if blocked.Status != "" {
		t.Fatal(blocked)
	}
	if apex != "chase.com" {
		t.Fatal(apex)
	}
	got := map[string]string{}
	for _, j := range jobs {
		got[j.Host] = j.Role
	}
	if got["chase.com"] != "apex" || got["www.chase.com"] != "www" || got["secure.chase.com"] != "login" {
		t.Fatalf("%v", jobs)
	}
	if len(jobs) != 3 {
		t.Fatalf("dupes %v", jobs)
	}
}

func TestBestHostWinsAndTimeoutIsNotANo(t *testing.T) {
	found := []probed{
		{job: Job{Host: "chase.com", Role: "apex"}, res: finished("chase.com", "D", "X25519", false)},
		{job: Job{Host: "www.chase.com", Role: "www"}, res: finished("www.chase.com", "A", "X25519MLKEM768", true)},
		{job: Job{Host: "secure.chase.com", Role: "login"}, res: probe.Result{
			Host: "secure.chase.com", Status: probe.StatusError,
			Error: "The handshake timed out. The server may be slow, or this network can't reach it.",
		}},
	}
	out := Finish("chase.com", found)
	if out.Host != "chase.com" || out.CheckedHost != "www.chase.com" || !out.QuantumSafe || out.Grade != "A" {
		t.Fatalf("%+v", out)
	}
	if len(out.Hosts) != 3 || out.Hosts[2].Status != probe.StatusError || out.Hosts[2].QuantumSafe {
		t.Fatalf("lines %+v", out.Hosts)
	}
	sum := Summary(out.Hosts)
	if !strings.Contains(sum, "chase.com no X25519") || !strings.Contains(sum, "www.chase.com hybrid X25519MLKEM768") || !strings.Contains(sum, "secure.chase.com unreachable") {
		t.Fatal(sum)
	}
}

func TestAllUnreachableIsNotAGrade(t *testing.T) {
	out := Finish("irs.gov", []probed{
		{job: Job{Host: "irs.gov", Role: "apex"}, res: probe.Result{Host: "irs.gov", Status: probe.StatusError, Error: "timed out"}},
		{job: Job{Host: "www.irs.gov", Role: "www"}, res: probe.Result{Host: "www.irs.gov", Status: probe.StatusError, Error: "timed out"}},
	})
	if out.Status != probe.StatusError || out.Grade != "" || out.QuantumSafe {
		t.Fatalf("%+v", out)
	}
	if !strings.Contains(out.Error, "Unreachable") || !strings.Contains(out.Error, "not a no") {
		t.Fatal(out.Error)
	}
}

func TestNextHost(t *testing.T) {
	got, err := nextHost("chase.com", "https://www.chase.com/personal")
	if err != nil || got != "www.chase.com" {
		t.Fatal(got, err)
	}
	if _, err := nextHost("chase.com", "https://127.0.0.1/"); err == nil {
		t.Fatal("private redirect accepted")
	}
	if h, _ := nextHost("chase.com", "http://www.chase.com/"); h != "" {
		t.Fatal("http redirect should be ignored")
	}
}
