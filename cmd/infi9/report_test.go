package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestReportCommand(t *testing.T) {
	var out bytes.Buffer
	code, err := runReport([]string{"--demo"}, &out)
	if err != nil || code != 2 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	if !strings.Contains(out.String(), "infi9 report for demo") {
		t.Fatalf("output:\n%s", out.String())
	}
	out.Reset()
	// Flags after checks, JSON, exit-zero.
	code, err = runReport([]string{"gateways", "--demo", "--format", "json", "--exit-zero"}, &out)
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	var r struct {
		Checks []struct{ Name string }
	}
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || len(r.Checks) != 1 || r.Checks[0].Name != "gateways" {
		t.Fatalf("json: %v %+v", err, r)
	}
	if code, err := runReport([]string{"--demo", "bogus"}, &out); err == nil || code != 3 {
		t.Fatalf("bogus check: code=%d err=%v", code, err)
	}
	if code, _ := runReport([]string{"--demo", "--window", "soon"}, &out); code != 3 {
		t.Fatal("bad window accepted")
	}
}

func TestStatusCommand(t *testing.T) {
	t.Setenv("INFI9_CACHE_DIR", t.TempDir())
	var out, errb bytes.Buffer
	if code := runStatus([]string{"--demo"}, &out, &errb); code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errb.String())
	}
	if got := strings.TrimSpace(out.String()); !strings.HasPrefix(got, "infi9 #[fg=red,bold]✗") {
		t.Fatalf("status = %q", got)
	}
	out.Reset()
	start := time.Now()
	runStatus([]string{"--demo", "--format", "plain", "--label", "acme"}, &out, &errb)
	if got := strings.TrimSpace(out.String()); !strings.HasPrefix(got, "acme ✗") || strings.Contains(got, "#[") {
		t.Fatalf("plain status = %q", got)
	}
	_ = start
	out.Reset()
	runStatus([]string{"--demo", "--format", "plain", "--cache", "0", "findings"}, &out, &errb)
	if got := strings.TrimSpace(out.String()); got != "infi9 ✗2" {
		t.Fatalf("findings status = %q", got)
	}
}

func TestParseDays(t *testing.T) {
	for in, want := range map[string]time.Duration{"30d": 720 * time.Hour, "1.5d": 36 * time.Hour, "72h": 72 * time.Hour} {
		if got, err := parseDays(in); err != nil || got != want {
			t.Errorf("%s = %v, %v", in, got, err)
		}
	}
	if _, err := parseDays("xd"); err == nil {
		t.Error("xd accepted")
	}
}
