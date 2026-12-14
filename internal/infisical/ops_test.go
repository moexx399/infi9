package infisical

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// recorder answers fixed JSON per path and records the queries it saw.
type recorder struct {
	t       *testing.T
	replies map[string]any
	queries map[string]url.Values
	methods map[string]string
	bodies  map[string]string
}

func newRecorder(t *testing.T, replies map[string]any) *recorder {
	return &recorder{t: t, replies: replies, queries: map[string]url.Values{}, methods: map[string]string{}, bodies: map[string]string{}}
}

func (rc *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rc.queries[r.URL.Path] = r.URL.Query()
	rc.methods[r.URL.Path] = r.Method
	b, _ := io.ReadAll(r.Body)
	rc.bodies[r.URL.Path] = string(b)
	reply, ok := rc.replies[r.URL.Path]
	if !ok {
		routeNotFound(w, r)
		return
	}
	if status, ok := reply.(int); ok {
		writeJSON(w, status, map[string]any{"message": "nope"})
		return
	}
	writeJSON(w, 200, reply)
}

func TestRecursiveListAndValues(t *testing.T) {
	rc := newRecorder(t, map[string]any{"/api/v4/secrets": map[string]any{"secrets": []map[string]any{
		{"id": "1", "secretKey": "A", "secretValue": "x", "secretPath": "/sub", "type": "shared"},
		{"id": "2", "secretKey": "B", "secretValue": "y", "type": "shared"},
		{"id": "3", "secretKey": "A", "secretValue": "mine", "secretPath": "/sub", "type": "personal"},
	}}})
	c := newTestClient(t, rc, nil)
	ss, err := c.ListSecretsRecursive(context.Background(), "p", "dev", "/")
	if err != nil || len(ss) != 2 || ss[0].Value != "" || ss[1].Path != "/" {
		t.Fatalf("recursive = %+v, %v", ss, err)
	}
	q := rc.queries["/api/v4/secrets"]
	if q.Get("recursive") != "true" || q.Get("viewSecretValue") != "false" {
		t.Fatalf("query = %v", q)
	}
	vals, err := c.ListSecretValues(context.Background(), "p", "dev", "/")
	if err != nil || vals["/sub/A"] != "x" || vals["/B"] != "y" || len(vals) != 2 {
		t.Fatalf("values = %v, %v", vals, err)
	}
	if rc.queries["/api/v4/secrets"].Get("viewSecretValue") != "true" {
		t.Fatal("values call must ask for values")
	}
}

func TestOpsEndpoints(t *testing.T) {
	rc := newRecorder(t, map[string]any{
		"/api/v1/secret-syncs":                 map[string]any{"secretSyncs": []map[string]any{{"id": "s", "name": "gh", "syncStatus": "failed", "lastSyncMessage": "denied", "environment": map[string]any{"slug": "prod"}, "folder": map[string]any{"path": "/"}}}},
		"/api/v1/cert-manager/syncs":           map[string]any{"pkiSyncs": []map[string]any{{"id": "p", "name": "acm", "syncStatus": "succeeded", "lastHealthCheckStatus": "healthy"}}},
		"/api/v2/secret-rotations":             map[string]any{"secretRotations": []map[string]any{{"id": "r", "name": "pg", "type": "postgres-credentials", "rotationInterval": 30, "nextRotationAt": "2027-01-01T00:00:00Z"}}},
		"/api/v1/dynamic-secrets":              map[string]any{"dynamicSecrets": []map[string]any{{"id": "d", "name": "ro", "type": "sql-database", "revocationFailing": true}}},
		"/api/v1/dynamic-secrets/ro/leases":    map[string]any{"leases": []map[string]any{{"id": "l", "expireAt": "2027-01-01T00:00:00Z"}}},
		"/api/v1/organization/audit-logs":      map[string]any{"auditLogs": []map[string]any{{"id": "a", "event": map[string]any{"type": "get-secrets", "class": "data-access", "metadata": map[string]any{"secretPath": "/"}}, "actor": map[string]any{"type": "user", "metadata": map[string]any{"email": "b@x"}}}}},
		"/api/v1/kms/keys":                     map[string]any{"keys": []map[string]any{{"id": "k", "name": "wrap"}}, "totalCount": 1},
		"/api/v2/secret-scanning/findings":     map[string]any{"findings": []map[string]any{{"id": "f", "rule": "aws", "details": map[string]any{"file": "a.tf", "startLine": 3}}}, "totalCount": 1},
		"/api/v2/secret-scanning/data-sources": map[string]any{"dataSources": []map[string]any{{"id": "ds", "name": "gh"}}},
	})
	c := newTestClient(t, rc, nil)
	ctx := context.Background()
	ss, err := c.ListSecretSyncs(ctx, "p1")
	if err != nil || ss[0].SyncStatus != "failed" || ss[0].Environment.Slug != "prod" {
		t.Fatalf("syncs = %+v, %v", ss, err)
	}
	ps, err := c.ListPkiSyncs(ctx, "p2")
	if err != nil || ps[0].HealthStatus != "healthy" {
		t.Fatalf("pki syncs = %+v, %v", ps, err)
	}
	rs, err := c.ListSecretRotations(ctx, "p1")
	if err != nil || rs[0].RotationInterval != 30 || rs[0].NextRotationAt.Year() != 2027 {
		t.Fatalf("rotations = %+v, %v", rs, err)
	}
	ds, err := c.ListDynamicSecrets(ctx, "api", "prod", "/")
	if err != nil || !ds[0].RevocationFailing {
		t.Fatalf("dynamic = %+v, %v", ds, err)
	}
	ls, err := c.ListDynamicSecretLeases(ctx, "api", "prod", "/", "ro")
	if err != nil || len(ls) != 1 {
		t.Fatalf("leases = %+v, %v", ls, err)
	}
	since := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	al, err := c.ListAuditLogs(ctx, AuditQuery{ProjectID: "p1", Since: since, Offset: 100, Limit: 50})
	if err != nil || al[0].Actor.Metadata["email"] != "b@x" {
		t.Fatalf("audit = %+v, %v", al, err)
	}
	ks, err := c.ListKMSKeys(ctx, "kp")
	if err != nil || ks[0].Name != "wrap" {
		t.Fatalf("keys = %+v, %v", ks, err)
	}
	fs, err := c.ListScanFindings(ctx, "sp")
	if err != nil || fs[0].Details.File != "a.tf" {
		t.Fatalf("findings = %+v, %v", fs, err)
	}
	if _, err := c.ListScanDataSources(ctx, "sp"); err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]string{
		"/api/v1/secret-syncs":                 {"projectId": "p1"},
		"/api/v1/cert-manager/syncs":           {"projectId": "p2"},
		"/api/v2/secret-rotations":             {"projectId": "p1"},
		"/api/v1/dynamic-secrets":              {"projectSlug": "api", "environmentSlug": "prod", "path": "/"},
		"/api/v1/organization/audit-logs":      {"projectId": "p1", "startDate": "2026-12-01T00:00:00Z", "offset": "100", "limit": "50"},
		"/api/v1/kms/keys":                     {"projectId": "kp"},
		"/api/v2/secret-scanning/findings":     {"projectId": "sp"},
		"/api/v2/secret-scanning/data-sources": {"projectId": "sp"},
	}
	for path, params := range want {
		for k, v := range params {
			if got := rc.queries[path].Get(k); got != v {
				t.Errorf("%s %s = %q, want %q", path, k, got, v)
			}
		}
		if rc.methods[path] != http.MethodGet {
			t.Errorf("%s used %s", path, rc.methods[path])
		}
	}
}

func TestAccessEndpoints(t *testing.T) {
	rc := newRecorder(t, map[string]any{
		"/api/v1/projects/p/memberships":                          map[string]any{"memberships": []map[string]any{{"userId": "u", "user": map[string]any{"email": "b@x", "firstName": "B", "lastName": "M"}, "roles": []map[string]any{{"role": "admin"}}}}},
		"/api/v1/projects/p/identity-memberships":                 map[string]any{"identityMemberships": []map[string]any{{"identityId": "i", "identity": map[string]any{"name": "ci", "authMethods": []map[string]any{{"type": "universal-auth"}}}, "roles": []map[string]any{{"role": "custom", "customRoleSlug": "prod-ro", "isTemporary": true, "temporaryAccessEndTime": "2027-01-01T00:00:00Z"}}}}, "totalCount": 1},
		"/api/v1/projects/p/roles":                                map[string]any{"roles": []map[string]any{{"id": "r", "slug": "admin"}}},
		"/api/v2/organizations/o/identity-memberships":            map[string]any{"identityMemberships": []map[string]any{{"identityId": "i", "role": "member", "customRole": map[string]any{"slug": "ops"}, "identity": map[string]any{"name": "ci", "authMethods": []map[string]any{{"type": "universal-auth"}}}}}, "totalCount": 1},
		"/api/v1/auth/universal-auth/identities/i/client-secrets": map[string]any{"clientSecretData": []map[string]any{{"id": "cs", "clientSecretPrefix": "ab12", "clientSecretTTL": 3600, "createdAt": "2027-01-01T00:00:00Z"}}},
	})
	c := newTestClient(t, rc, nil)
	ctx := context.Background()
	ms, err := c.ListProjectMembers(ctx, "p")
	if err != nil || len(ms) != 2 {
		t.Fatalf("members = %+v, %v (groups route missing must be tolerated)", ms, err)
	}
	if ms[0].Name != "B M" || ms[1].Kind != "identity" || ms[1].Roles[0].Name() != "prod-ro" || ms[1].AuthMethods[0] != "universal-auth" {
		t.Fatalf("members = %+v", ms)
	}
	if rs, err := c.ListProjectRoles(ctx, "p"); err != nil || rs[0].Slug != "admin" {
		t.Fatalf("roles = %+v, %v", rs, err)
	}
	ids, err := c.ListOrgIdentities(ctx, "o")
	if err != nil || ids[0].Role != "ops" {
		t.Fatalf("identities = %+v, %v", ids, err)
	}
	cs, err := c.ListClientSecrets(ctx, "i")
	if err != nil || cs[0].ExpiresAt() != time.Date(2027, 1, 1, 1, 0, 0, 0, time.UTC) {
		t.Fatalf("client secrets = %+v, %v", cs, err)
	}
	if (ClientSecret{}).ExpiresAt() != (time.Time{}) {
		t.Fatal("TTL 0 must mean never")
	}
}

func TestPamApprovalsAndDecisionNeverRetried(t *testing.T) {
	var posts atomic.Int32
	var body string
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/pam/access-requests/pending-my-approval":
			writeJSON(w, 200, map[string]any{"requests": []map[string]any{{"id": "r1", "requesterName": "Sam", "accountName": "db", "requestData": map[string]any{"duration": "1h"}}}})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/approval-policies/pam-access/requests/r1/"):
			posts.Add(1)
			b, _ := io.ReadAll(r.Body)
			body = r.URL.Path + " " + string(b)
			// Even a token error must not trigger a second POST.
			writeJSON(w, 403, map[string]any{"message": "invalid token", "error": "TokenError"})
		default:
			routeNotFound(w, r)
		}
	}), nil)
	ctx := context.Background()
	rs, err := c.ListPamApprovals(ctx)
	if err != nil || rs[0].RequestData.Duration != "1h" {
		t.Fatalf("approvals = %+v, %v", rs, err)
	}
	err = c.DecidePamAccessRequest(ctx, "r1", true, "ok by me")
	if err == nil || posts.Load() != 1 {
		t.Fatalf("err=%v posts=%d", err, posts.Load())
	}
	var parsed map[string]string
	_ = json.Unmarshal([]byte(strings.SplitN(body, " ", 2)[1]), &parsed)
	if !strings.HasSuffix(strings.SplitN(body, " ", 2)[0], "/approve") || parsed["comment"] != "ok by me" {
		t.Fatalf("body = %s", body)
	}
	_ = c.DecidePamAccessRequest(ctx, "r1", false, "")
	if !strings.Contains(body, "/reject") {
		t.Fatalf("reject path = %s", body)
	}
	var _ Writer = c
}

func TestNetworkEndpoints(t *testing.T) {
	rc := newRecorder(t, map[string]any{
		"/api/v2/gateways":        []map[string]any{{"id": "g", "name": "dc1", "relayId": "r", "heartbeat": "2026-12-13T10:00:00Z", "heartbeatTTL": 60, "connectedResourcesCount": 3, "identity": map[string]any{"name": "gw"}}},
		"/api/v1/relays":          []map[string]any{{"id": "r", "name": "relay", "host": "relay.example", "heartbeat": "2026-12-13T10:00:00Z"}},
		"/api/v1/app-connections": map[string]any{"appConnections": []map[string]any{{"id": "c", "name": "aws", "app": "aws", "method": "assume-role", "gatewayId": "g", "credentials": map[string]any{"roleArn": "x"}}}},
	})
	c := newTestClient(t, rc, nil)
	ctx := context.Background()
	gws, err := c.ListGateways(ctx)
	if err != nil || gws[0].ResourceCount != 3 || gws[0].Identity.Name != "gw" {
		t.Fatalf("gateways = %+v, %v", gws, err)
	}
	now := time.Date(2026, 12, 13, 10, 1, 0, 0, time.UTC)
	if !gws[0].Healthy(now) || gws[0].Healthy(now.Add(time.Minute)) {
		t.Fatal("gateway health window: TTL 60s + 30s buffer")
	}
	rs, err := c.ListRelays(ctx)
	if err != nil || !rs[0].Healthy(now) || rs[0].Healthy(now.Add(2*time.Hour)) {
		t.Fatalf("relays = %+v, %v", rs, err)
	}
	cs, err := c.ListAppConnections(ctx)
	if err != nil || cs[0].GatewayID != "g" {
		t.Fatalf("connections = %+v, %v", cs, err)
	}
	if (Gateway{Name: "new"}).Registered() {
		t.Fatal("a gateway that never connected is not registered")
	}
	direct := Gateway{DirectAddress: "10.0.0.1:443", DirectHeartbeat: now, HeartbeatTTL: 60}
	if !direct.Healthy(now) {
		t.Fatal("direct heartbeat ignored")
	}
}

func TestChangeRequestsClient(t *testing.T) {
	var reviewBody string
	var reviews atomic.Int32
	detail := map[string]any{"approval": map[string]any{
		"id": "cr1", "slug": "x", "status": "open", "environment": "prod", "secretPath": "/",
		"policy":    map[string]any{"name": "p", "approvals": 2, "approvers": []map[string]any{{"userId": "u1", "email": "a@x"}}},
		"reviewers": []map[string]any{{"userId": "u2", "status": "approved", "comment": "ok"}},
		"commits": []map[string]any{
			{"op": "update", "secretKey": "A", "secretValue": "new-secret", "secretValueHidden": false,
				"secretVersion": map[string]any{"id": "v", "version": 1, "secretKey": "A", "secretValue": "old-secret", "secretValueHidden": false},
				"secret":        map[string]any{"id": "s", "version": 2, "secretKey": "A", "secretValue": "live-secret", "secretValueHidden": false}},
			{"op": "update", "secretKey": "B", "secretValue": "same", "secretVersion": map[string]any{"version": 1, "secretKey": "B", "secretValue": "same"}},
		},
	}}
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/secret-approval-requests":
			if r.URL.Query().Get("projectId") != "p1" || r.URL.Query().Get("status") != "open" {
				t.Errorf("query = %v", r.URL.Query())
			}
			writeJSON(w, 200, map[string]any{"approvals": []map[string]any{{"id": "cr1", "status": "open", "commits": []map[string]any{{"op": "update"}}}}, "totalCount": 1})
		case r.URL.Path == "/api/v1/secret-approval-requests/cr1" && r.Method == http.MethodGet:
			writeJSON(w, 200, detail)
		case r.URL.Path == "/api/v1/secret-approval-requests/cr1/review":
			reviews.Add(1)
			b, _ := io.ReadAll(r.Body)
			reviewBody = string(b)
			writeJSON(w, 500, map[string]any{"message": "boom"})
		default:
			routeNotFound(w, r)
		}
	}), nil)
	ctx := context.Background()
	list, err := c.ListChangeRequests(ctx, "p1", "open")
	if err != nil || len(list) != 1 || list[0].Commits[0].Op != "update" {
		t.Fatalf("list = %+v, %v", list, err)
	}
	cr, err := c.GetChangeRequest(ctx, "cr1", false)
	if err != nil {
		t.Fatal(err)
	}
	a, b := cr.Commits[0], cr.Commits[1]
	if a.Value != "" || a.Base.Value != "" || a.Secret.Value != "" {
		t.Fatal("values must be stripped")
	}
	if !a.ValueChanged() || b.ValueChanged() || !a.Stale() || b.Stale() {
		t.Fatalf("changed/stale: a=%v/%v b=%v/%v", a.ValueChanged(), a.Stale(), b.ValueChanged(), b.Stale())
	}
	if ok, no := cr.Approvals(); ok != 1 || no != 0 || cr.State() != "open" {
		t.Fatalf("approvals %d %d %s", ok, no, cr.State())
	}
	cr, _ = c.GetChangeRequest(ctx, "cr1", true)
	if cr.Commits[0].Value != "new-secret" || cr.Commits[0].Base.Value != "old-secret" {
		t.Fatal("withValues must keep values")
	}
	if err := c.ReviewChangeRequest(ctx, "cr1", false, "nope"); err == nil || reviews.Load() != 1 {
		t.Fatalf("review: %v, %d posts (must not retry)", err, reviews.Load())
	}
	if !strings.Contains(reviewBody, `"status":"rejected"`) || !strings.Contains(reviewBody, `"comment":"nope"`) {
		t.Fatalf("body = %s", reviewBody)
	}
}
