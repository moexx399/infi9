package kube

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func demo(t *testing.T) Result {
	t.Helper()
	now := time.Now()
	r, err := Fetch(context.Background(), NewDemo(now), now)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func get(t *testing.T, r Result, key string) Resource {
	t.Helper()
	for _, x := range r.Resources {
		if x.Key() == key {
			return x
		}
	}
	t.Fatalf("%s not found", key)
	return Resource{}
}

func TestStaticSecretV1beta1(t *testing.T) {
	r := demo(t)
	ok := get(t, r, "InfisicalStaticSecret/api/api-gateway-env")
	if ok.Health != Healthy || ok.Status != "synced" || ok.Auth != "universal-auth" || ok.AuthRef != "api/infisical-auth" ||
		ok.Refresh != time.Minute || ok.Targets[0] != "Secret api/api-gateway-env" || !strings.Contains(ok.Affected, "api/gateway") {
		t.Fatalf("ok = %+v", ok)
	}
	if s := ok.Sources[0]; s.ProjectSlug != "api-gateway" || s.Env != "prod" || s.Path != "/" {
		t.Fatalf("source = %+v", s)
	}
	bad := get(t, r, "InfisicalStaticSecret/billing/billing-env")
	if bad.Health != Failing || !strings.Contains(bad.Message, "403") || bad.LastSync.After(time.Now().Add(-25*time.Hour)) {
		t.Fatalf("failing = %+v", bad)
	}
	stale := get(t, r, "InfisicalStaticSecret/web/storefront-env")
	if stale.Health != Pending || stale.Status != "stale" {
		t.Fatalf("stale = %+v", stale)
	}
	cm := get(t, r, "InfisicalStaticSecret/api/api-gateway-backend")
	if cm.Health != Healthy || cm.Targets[0] != "ConfigMap api/backend-config" || !cm.Sources[0].Recursive || cm.Sources[0].ProjectID != "p-api" {
		t.Fatalf("configmap/recursive/instant = %+v", cm)
	}
}

func TestOtherKinds(t *testing.T) {
	r := demo(t)
	push := get(t, r, "InfisicalStaticSecretPush/data/airflow-generated")
	if push.Managed != 2 || push.Sources[0].Path != "/airflow" || push.Targets[0] != "from Secret data/airflow-fernet" {
		t.Fatalf("push = %+v", push)
	}
	lease := get(t, r, "InfisicalDynamicSecretLease/api/orders-db-ro")
	if lease.Lease == nil || lease.Lease.ID != "lease-7f3a" || lease.Sources[0].Name != "orders-db-readonly" {
		t.Fatalf("lease = %+v", lease)
	}
	auth := get(t, r, "InfisicalAuth/web/infisical-auth")
	if auth.Status != "not ready" || auth.Health != Failing || auth.AuthRef != "infisical-system/infisical" || auth.Auth != "universal" {
		t.Fatalf("auth = %+v", auth)
	}
	conn := get(t, r, "InfisicalConnection/infisical-system/infisical")
	if conn.Status != "ready" || conn.Address != "https://app.infisical.com" {
		t.Fatalf("conn = %+v", conn)
	}
	legacy := get(t, r, "InfisicalSecret/billing/stripe-legacy")
	if legacy.Kind.Deprecated != "InfisicalStaticSecret" || legacy.Health != Healthy || legacy.Auth != "universalAuth" ||
		legacy.Sources[0].ProjectSlug != "billing" || legacy.Targets[0] != "Secret billing/stripe" || legacy.Refresh != time.Minute {
		t.Fatalf("legacy = %+v", legacy)
	}
	if len(r.Missing) != 1 || r.Missing[0] != "InfisicalDynamicSecret" {
		t.Fatalf("missing = %v", r.Missing)
	}
	if r.Resources[0].Health != Failing {
		t.Fatal("failing resources should sort first")
	}
}

func TestExpiredLeaseAndPendingGeneration(t *testing.T) {
	now := time.Now()
	raw := `{"items":[{"metadata":{"namespace":"a","name":"l","generation":3},"spec":{"dynamicSecret":{"projectSlug":"p","environmentSlug":"e","secretPath":"/","name":"db"}},
	"status":{"observedGeneration":3,"conditions":[{"type":"secrets.infisical.com/LastReconcileStatus","status":"True","lastTransitionTime":"` + now.Add(-time.Hour).UTC().Format(time.RFC3339) + `"}],
	"lease":{"id":"x","expiresAt":"` + now.Add(-time.Minute).UTC().Format(time.RFC3339) + `"}}},
	{"metadata":{"namespace":"a","name":"s","generation":4},"spec":{},"status":{"observedGeneration":3,"conditions":[{"type":"secrets.infisical.com/LastReconcileStatus","status":"True","lastTransitionTime":"` + now.UTC().Format(time.RFC3339) + `"}]}}]}`
	k, _ := KindByName("InfisicalDynamicSecretLease")
	rs, err := Parse(k, []byte(raw), now)
	if err != nil || rs[0].Health != Failing || !strings.Contains(rs[0].Message, "lease expired") {
		t.Fatalf("expired lease: %+v %v", rs, err)
	}
	if rs[1].Health != Pending || !strings.Contains(rs[1].Message, "spec changed") {
		t.Fatalf("pending generation: %+v", rs[1])
	}
}

func TestKubectlArgsAndErrors(t *testing.T) {
	var mu sync.Mutex // Fetch lists kinds concurrently
	var got []string
	kc := &Kubectl{KubeCtx: "prod", Run: func(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
		mu.Lock()
		got = append([]string{name}, args...)
		mu.Unlock()
		if strings.Contains(strings.Join(args, " "), "infisicalsecrets.") {
			return nil, []byte("error: the server doesn't have a resource type \"infisicalsecrets\"\n"), errors.New("exit 1")
		}
		if strings.Contains(strings.Join(args, " "), "infisicalauths.") {
			return nil, []byte("Error from server (Forbidden): infisicalauths is forbidden: User \"x\" cannot list\nmore"), errors.New("exit 1")
		}
		return []byte(`{"items":[]}`), nil, nil
	}}
	k, _ := KindByName("infisicalstaticsecrets")
	if _, err := kc.List(context.Background(), k); err != nil {
		t.Fatal(err)
	}
	want := "kubectl --context prod get infisicalstaticsecrets.v1beta1.secrets.infisical.com -o json --request-timeout=20s --all-namespaces"
	if strings.Join(got, " ") != want {
		t.Fatalf("args = %q", strings.Join(got, " "))
	}
	for _, a := range got {
		if a == "secrets" || a == "secret" || a == "configmaps" {
			t.Fatal("must never read Secrets/ConfigMaps")
		}
	}
	legacy, _ := KindByName("InfisicalSecret")
	if _, err := kc.List(context.Background(), legacy); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("missing CRD: %v", err)
	}
	auth, _ := KindByName("InfisicalAuth")
	if _, err := kc.List(context.Background(), auth); err == nil || !strings.Contains(err.Error(), "forbidden") || strings.Contains(err.Error(), "more") {
		t.Fatalf("forbidden: %v", err)
	}
	kc.Namespace = "api"
	if a := strings.Join(kc.Args(k), " "); !strings.HasSuffix(a, "--namespace api") {
		t.Fatalf("namespaced args = %s", a)
	}
	res, err := Fetch(context.Background(), kc, time.Now())
	if err != nil || res.Errors["InfisicalAuth"] == nil || len(res.Missing) != 1 {
		t.Fatalf("fetch: %+v %v", res, err)
	}
	none := map[string]bool{}
	for _, k := range Kinds {
		none[k.ID()] = true
	}
	if _, err := Fetch(context.Background(), &Fake{Missing: none}, time.Now()); err == nil {
		t.Fatal("no CRDs at all must be an error")
	}
	// Only ESO installed is fine.
	onlyESO := map[string]bool{}
	for _, k := range Kinds {
		onlyESO[k.ID()] = k.FamilyName() != FamilyESO
	}
	res, err = Fetch(context.Background(), &Fake{Missing: onlyESO}, time.Now())
	if err != nil || res.Installed(FamilyOperator) || !res.Installed(FamilyESO) {
		t.Fatalf("only ESO: %v %+v", err, res.Missing)
	}
	if _, err := Fetch(context.Background(), &Fake{Err: errors.New("dial tcp: refused")}, time.Now()); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("all failing: %v", err)
	}
}

func TestSourceString(t *testing.T) {
	for src, want := range map[Source]string{
		{ProjectSlug: "api", Env: "prod", Path: "/", Recursive: true}:        "api prod:/**",
		{ProjectSlug: "api", Env: "prod", Path: "/backend", Recursive: true}: "api prod:/backend/**",
		{ProjectID: "p1", Env: "dev"}:                                        "p1 dev:/",
	} {
		if got := src.String(); got != want {
			t.Errorf("%+v: %q, want %q", src, got, want)
		}
	}
}

func TestSourceMatches(t *testing.T) {
	s := Source{ProjectSlug: "api", Env: "prod", Path: "/backend", Recursive: true}
	cases := []struct {
		id, slug, env, path string
		want                bool
	}{
		{"", "api", "prod", "/backend", true},
		{"", "api", "prod", "/backend/workers", true},
		{"", "api", "prod", "/backendx", false},
		{"", "api", "prod", "/", false},
		{"", "api", "dev", "/backend", false},
		{"p-1", "other", "prod", "/backend", false},
	}
	for _, c := range cases {
		if got := s.Matches(c.id, c.slug, c.env, c.path); got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
	byID := Source{ProjectID: "p-1", Env: "prod", Path: "/"}
	if !byID.Matches("p-1", "x", "prod", "") || byID.Matches("p-1", "x", "prod", "/sub") {
		t.Error("project ID / non-recursive matching")
	}
}

func TestConditionPolarityAndLastSync(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	c := func(typ, status, msg string, at time.Time) map[string]any {
		return map[string]any{"type": Group + "/" + typ, "status": status, "message": msg, "lastTransitionTime": at.Format(time.RFC3339)}
	}
	list := func(conds ...any) []byte {
		b, _ := json.Marshal(map[string]any{"items": []any{map[string]any{
			"metadata": map[string]any{"namespace": "ns", "name": "x"},
			"spec":     map[string]any{"syncOptions": map[string]any{"refreshInterval": "1m"}},
			"status":   map[string]any{"conditions": conds}}}})
		return b
	}
	push, _ := KindByName("InfisicalPushSecret")
	// Legacy push: Reconcile False and FailedTo* False mean success.
	rs, _ := Parse(push, list(c("Reconcile", "False", "Reconcile succeeded", now), c("FailedToCreateSecrets", "False", "No errors", now)), now)
	if rs[0].Health != Healthy {
		t.Fatalf("healthy legacy push reported %v: %s", rs[0].Health, rs[0].Message)
	}
	rs, _ = Parse(push, list(c("Reconcile", "False", "ok", now), c("FailedToUpdateSecrets", "True", "403 on PATCH", now)), now)
	if rs[0].Health != Failing || rs[0].Message != "403 on PATCH" {
		t.Fatalf("failed update not detected: %+v", rs[0])
	}
	rs, _ = Parse(push, list(c("Reconcile", "True", "Reconcile failed", now)), now)
	if rs[0].Health != Failing {
		t.Fatal("legacy push Reconcile=True is a failure")
	}

	// v1beta1: the last success time is in the message; the transition time
	// is the first success weeks ago and must not make the resource stale.
	static, _ := KindByName("InfisicalStaticSecret")
	first := now.Add(-30 * 24 * time.Hour)
	rs, _ = Parse(static, list(c("LastReconcileStatus", "True", "Reconciliation successful", first),
		c("LastSuccessfulReconcileAt", "True", now.Add(-40*time.Second).Format(time.RFC3339), first)), now)
	if rs[0].Health != Healthy || !rs[0].LastSync.Equal(now.Add(-40*time.Second)) {
		t.Fatalf("last sync = %v health %v (%s)", rs[0].LastSync, rs[0].Health, rs[0].Message)
	}
	// ...but a real gap makes it stale.
	rs, _ = Parse(static, list(c("LastReconcileStatus", "True", "ok", first),
		c("LastSuccessfulReconcileAt", "True", now.Add(-2*time.Hour).Format(time.RFC3339), first)), now)
	if rs[0].Status != "stale" {
		t.Fatalf("2h without sync at 1m refresh should be stale, got %s", rs[0].Status)
	}

	// v1alpha1 InfisicalSecret with syncConfig.resyncInterval.
	legacy, _ := KindByName("InfisicalSecret")
	b, _ := json.Marshal(map[string]any{"items": []any{map[string]any{"metadata": map[string]any{"name": "l", "namespace": "n"},
		"spec": map[string]any{"syncConfig": map[string]any{"resyncInterval": "30s", "instantUpdates": true}}}}})
	rs, _ = Parse(legacy, b, now)
	if rs[0].Refresh != 30*time.Second || !rs[0].Instant {
		t.Fatalf("syncConfig ignored: %+v", rs[0])
	}
}
