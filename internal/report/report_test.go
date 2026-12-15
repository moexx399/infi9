package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moexx399/infi9/internal/infisical"
	"github.com/moexx399/infi9/internal/kube"
)

func demoRun(t *testing.T, checks ...string) Report {
	t.Helper()
	d := infisical.NewDemo()
	r, err := Run(context.Background(), d, Options{Checks: checks, OrgID: d.Who.OrgID, Context: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func find(r Report, check, name string) (Item, bool) {
	for _, it := range r.Items {
		if it.Check == check && strings.HasPrefix(it.Name, name) {
			return it, true
		}
	}
	return Item{}, false
}

func TestRunDemo(t *testing.T) {
	r := demoRun(t)
	if r.Severity != Crit || len(r.Checks) != len(AllChecks)-1 {
		t.Fatalf("severity %v, %d checks", r.Severity, len(r.Checks))
	}
	want := map[string]Severity{
		"expiry/legacy.acme.dev":      Crit, // expired
		"expiry/api.acme.dev":         Warn, // 9d
		"expiry/legacy-jenkins":       Crit, // client secret in 4d
		"syncs/aws-ssm-prod":          Crit,
		"rotations/stripe-restricted": Crit,
		"findings/aws-access-token":   Crit,
		"gateways/dc2-gateway":        Crit,
		"gateways/relay-eu":           Crit,
		"gateways/new-gateway":        Warn,
		"connections/orders-pg":       Crit, // its gateway is down
		"connections/stripe":          Crit, // credential rotation failed
		"connections/aws-prod":        Warn, // a sync using it fails
	}
	for k, sev := range want {
		check, name, _ := strings.Cut(k, "/")
		it, ok := find(r, check, name)
		if !ok || it.Severity != sev {
			t.Errorf("%s: got %+v (found %v), want %v", k, it, ok, sev)
		}
	}
	for _, name := range []string{"payments-svc", "dc1-gateway", "k8s-gateway", "github-acme"} {
		for _, it := range r.Items {
			if strings.HasPrefix(it.Name, name) {
				t.Errorf("healthy %s reported: %+v", name, it)
			}
		}
	}
	// Sorted: all crit before warn.
	seenWarn := false
	for _, it := range r.Items {
		if it.Severity == Warn {
			seenWarn = true
		}
		if it.Severity == Crit && seenWarn {
			t.Fatal("items not sorted by severity")
		}
	}
}

func TestWindowsAndSelection(t *testing.T) {
	d := infisical.NewDemo()
	r, err := Run(context.Background(), d, Options{Checks: []string{"expiry"}, Window: 400 * 24 * time.Hour, Critical: time.Hour, OrgID: d.Who.OrgID})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Checks) != 1 || r.Checks[0].Name != "expiry" {
		t.Fatalf("checks = %+v", r.Checks)
	}
	if it, ok := find(r, "expiry", "payments-svc"); !ok || it.Severity != Warn {
		t.Fatalf("payments-svc within 400d should warn: %+v", it)
	}
	if it, _ := find(r, "expiry", "api.acme.dev"); it.Severity != Warn {
		t.Fatalf("critical window 1h: api.acme.dev should only warn, got %v", it.Severity)
	}
	if _, err := Run(context.Background(), d, Options{Checks: []string{"nope"}}); err == nil {
		t.Fatal("unknown check accepted")
	}
}

func TestUnreadableProjectsAreSkippedNotFatal(t *testing.T) {
	d := infisical.NewDemo()
	d.Fail = map[string]error{"ListSecretSyncs": errors.New("403 forbidden")}
	r := Report{}
	var err error
	r, err = Run(context.Background(), d, Options{Checks: []string{"syncs"}})
	if err != nil {
		t.Fatal(err)
	}
	c := r.Checks[0]
	if len(c.Skipped) == 0 || c.Checked == 0 {
		t.Fatalf("want skipped secret projects and checked pki syncs: %+v", c)
	}
	d.Fail["ListProjects"] = errors.New("boom")
	if _, err := Run(context.Background(), d, Options{}); err == nil {
		t.Fatal("project list failure must fail the run")
	}
}

func TestOutputs(t *testing.T) {
	r := demoRun(t)
	var b bytes.Buffer
	if err := WriteText(&b, r, false); err != nil {
		t.Fatal(err)
	}
	txt := b.String()
	for _, want := range []string{"CRIT", "CHECK", "gateways", "aws-ssm-prod", "AccessDeniedException"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text report lacks %q", want)
		}
	}
	b.Reset()
	if err := WriteJSON(&b, r); err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(b.Bytes(), &back); err != nil || back.Severity != Crit || len(back.Items) != len(r.Items) {
		t.Fatalf("json round trip: %v %v", err, back.Severity)
	}
	if strings.Contains(b.String(), `"at": "0001-01-01`) {
		t.Error("zero times should be omitted")
	}

	crit, warn := r.Counts()
	if got := StatusLine(&r, StatusOptions{}); got != "infi9 ✗"+itoa(crit)+" ⚠"+itoa(warn) {
		t.Errorf("plain status = %q", got)
	}
	if got := StatusLine(&r, StatusOptions{Tmux: true, Label: "prod"}); !strings.HasPrefix(got, "prod #[fg=red,bold]✗") || !strings.Contains(got, "#[default]") {
		t.Errorf("tmux status = %q", got)
	}
	ok := Report{Checks: []CheckResult{{Name: "syncs"}}}
	if got := StatusLine(&ok, StatusOptions{}); got != "infi9 ✓" {
		t.Errorf("ok status = %q", got)
	}
	if got := StatusLine(nil, StatusOptions{}); got != "infi9 ?" {
		t.Errorf("nil status = %q", got)
	}
	unk := Report{Checks: []CheckResult{{Name: "syncs", Severity: Unknown}}}
	if got := StatusLine(&unk, StatusOptions{Stale: true}); got != "infi9 ?~" {
		t.Errorf("unknown+stale status = %q", got)
	}
	if s := Summary(r); !strings.Contains(s, "syncs") || !strings.Contains(s, "gateways") {
		t.Errorf("summary = %q", s)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestCache(t *testing.T) {
	c := Cache{Dir: t.TempDir(), TTL: time.Minute}
	var runs atomic.Int32
	produce := func(context.Context) (Report, error) {
		runs.Add(1)
		return Report{Generated: time.Now(), Context: "x"}, nil
	}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		r, stale, err := c.Get(ctx, "k", produce)
		if err != nil || r == nil || stale {
			t.Fatalf("get: %v %v %v", r, stale, err)
		}
	}
	if runs.Load() != 1 {
		t.Fatalf("produced %d times, want 1", runs.Load())
	}
	// Expired + failing refresh: serve the stale report.
	c.TTL = 0
	r, stale, err := c.Get(ctx, "k", func(context.Context) (Report, error) { return Report{}, errors.New("offline") })
	if r == nil || !stale || err == nil {
		t.Fatalf("stale fallback: %v %v %v", r, stale, err)
	}
	// Someone else holds the lock: stale report, no second refresh.
	lock := c.path("k") + ".lock"
	if err := writeFile(lock); err != nil {
		t.Fatal(err)
	}
	r, stale, err = c.Get(ctx, "k", produce)
	if r == nil || !stale || err != nil || runs.Load() != 1 {
		t.Fatalf("locked: %v %v %v runs=%d", r, stale, err, runs.Load())
	}
	if _, _, err := c.Get(ctx, "other", produce); !errors.Is(err, ErrBusy) && err != nil {
		t.Fatalf("other key: %v", err)
	}
	if Key("a", Options{Checks: []string{"syncs", "expiry"}}) != Key("a", Options{Checks: []string{"expiry", "syncs"}}) {
		t.Fatal("key must not depend on check order")
	}
	if Key("a", Options{}) == Key("b", Options{}) {
		t.Fatal("key must depend on context")
	}
}

func TestKubernetesSeveralClusters(t *testing.T) {
	d := infisical.NewDemo()
	staging := kube.NewDemoStaging(time.Now())
	broken := kube.NewDemo(time.Now())
	broken.Ctx, broken.Err = "dev-kind", errors.New("connection refused")
	r, err := Run(context.Background(), d, Options{Checks: []string{CheckKubernetes}, OrgID: d.Who.OrgID, Context: "demo",
		Kube: []kube.Lister{kube.NewDemo(time.Now()), staging, broken}})
	if err != nil {
		t.Fatal(err)
	}
	if it, ok := find(r, CheckKubernetes, "staging-gke: web/infisical-auth"); !ok || it.Severity != Crit {
		t.Fatalf("staging item = %+v %v", it, ok)
	}
	if _, ok := find(r, CheckKubernetes, "prod-eks: billing/billing-env"); !ok {
		t.Fatal("prod item missing")
	}
	skipped := strings.Join(r.Checks[0].Skipped, "; ")
	if !strings.Contains(skipped, "dev-kind: cluster (connection refused)") {
		t.Fatalf("skipped = %s", skipped)
	}
	// Only one cluster: no prefix.
	r, _ = Run(context.Background(), d, Options{Checks: []string{CheckKubernetes}, OrgID: d.Who.OrgID, Context: "demo", Kube: []kube.Lister{staging}})
	if _, ok := find(r, CheckKubernetes, "web/infisical-auth"); !ok {
		t.Fatal("single-cluster names must not be prefixed")
	}
}
