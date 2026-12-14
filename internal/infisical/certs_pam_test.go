package infisical

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestListCertificatesSearchPagesAndSorts(t *testing.T) {
	var bodies []map[string]any
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/projects/p1/certificates/search" {
			routeNotFound(w, r)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		certs := []map[string]any{}
		n := 100
		if body["offset"].(float64) == 100 {
			n = 20
		}
		for i := 0; i < n; i++ {
			certs = append(certs, map[string]any{"id": "c", "commonName": "x", "status": "active", "notAfter": "2027-01-02T03:04:05Z"})
		}
		writeJSON(w, 200, map[string]any{"certificates": certs, "totalCount": 120})
	}), nil)
	certs, err := c.ListCertificates(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 120 {
		t.Fatalf("got %d certificates, want 120", len(certs))
	}
	if len(bodies) != 2 || bodies[0]["sortBy"] != "notAfter" || bodies[0]["sortOrder"] != "asc" || bodies[0]["limit"].(float64) != 100 {
		t.Fatalf("bodies = %v", bodies)
	}
	if certs[0].NotAfter.Year() != 2027 {
		t.Fatalf("notAfter = %v", certs[0].NotAfter)
	}
}

func TestListCertificatesRetriesPostBodyAfterTokenError(t *testing.T) {
	var logins int
	var lastBody string
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/universal-auth/login":
			logins++
			writeJSON(w, 200, map[string]any{"accessToken": "t" + string(rune('0'+logins)), "expiresIn": 3600})
		case "/api/v1/projects/p/certificates/search":
			b, _ := io.ReadAll(r.Body)
			lastBody = string(b)
			if r.Header.Get("Authorization") == "Bearer t1" {
				writeJSON(w, 403, map[string]any{"message": "invalid token", "error": "TokenError"})
				return
			}
			writeJSON(w, 200, map[string]any{"certificates": []any{}, "totalCount": 0})
		default:
			routeNotFound(w, r)
		}
	}), &UniversalAuth{ClientID: "a", ClientSecret: "b"})
	if _, err := c.ListCertificates(context.Background(), "p"); err != nil {
		t.Fatal(err)
	}
	if logins != 2 || !strings.Contains(lastBody, `"offset":0`) {
		t.Fatalf("logins=%d body=%q (body must be resent on retry)", logins, lastBody)
	}
}

func TestListCertificatesLegacyFallback(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/p/certificates" {
			writeJSON(w, 200, map[string]any{"certificates": []map[string]any{{"id": "old", "commonName": "legacy"}}, "totalCount": 1})
			return
		}
		routeNotFound(w, r)
	}), nil)
	certs, err := c.ListCertificates(context.Background(), "p")
	if err != nil || len(certs) != 1 || certs[0].ID != "old" {
		t.Fatalf("certs = %+v, %v", certs, err)
	}
}

func TestCertManagerCallsPassProjectID(t *testing.T) {
	seen := map[string]string{}
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[r.URL.Path] = r.URL.Query().Get("projectId")
		switch r.URL.Path {
		case "/api/v1/cert-manager/certificates/c1":
			writeJSON(w, 200, map[string]any{"certificate": map[string]any{"id": "c1", "fingerprints": map[string]any{"sha256": "AB:CD"}}})
		case "/api/v1/cert-manager/certificates/c1/certificate":
			writeJSON(w, 200, map[string]any{"certificate": "-----BEGIN CERTIFICATE-----", "certificateChain": "chain", "serialNumber": "01"})
		case "/api/v1/cert-manager/certificate-profiles":
			writeJSON(w, 200, map[string]any{"certificateProfiles": []map[string]any{{"id": "pr", "slug": "web", "certificateAuthority": map[string]any{"name": "ca"}, "metrics": map[string]any{"activeCertificates": 2}}}})
		case "/api/v1/cert-manager/alerts":
			writeJSON(w, 200, map[string]any{"alerts": []map[string]any{{"id": "a", "name": "exp", "channels": []map[string]any{{"channelType": "slack"}}}}, "total": 1})
		case "/api/v1/cert-manager/applications":
			if r.URL.Query().Has("isMember") {
				t.Error("isMember sent: it would hide applications the caller is not a member of")
			}
			writeJSON(w, 200, map[string]any{"applications": []map[string]any{{"id": "app", "name": "payments", "certificateCount": 3, "isMember": true}}, "total": 1})
		case "/api/v1/projects/p9/cas":
			writeJSON(w, 200, map[string]any{"cas": []map[string]any{{"id": "ca", "name": "root", "type": "root", "notAfter": "2030-01-01T00:00:00Z"}}})
		default:
			routeNotFound(w, r)
		}
	}), nil)
	ctx := context.Background()
	cert, err := c.GetCertificate(ctx, "p9", "c1")
	if err != nil || cert.SHA256() != "AB:CD" {
		t.Fatalf("cert = %+v, %v", cert, err)
	}
	pem, err := c.GetCertificatePEM(ctx, "p9", "c1")
	if err != nil || pem.CertificateChain != "chain" {
		t.Fatalf("pem = %+v, %v", pem, err)
	}
	profiles, err := c.ListCertProfiles(ctx, "p9", "")
	if err != nil || len(profiles) != 1 || profiles[0].Metrics.Active != 2 || profiles[0].CertificateAuthority.Name != "ca" {
		t.Fatalf("profiles = %+v, %v", profiles, err)
	}
	alerts, err := c.ListCertAlerts(ctx, "p9")
	if err != nil || len(alerts) != 1 || alerts[0].Channels[0].ChannelType != "slack" {
		t.Fatalf("alerts = %+v, %v", alerts, err)
	}
	apps, err := c.ListCertApplications(ctx, "p9")
	if err != nil || len(apps) != 1 || apps[0].CertificateCount != 3 || !apps[0].IsMember {
		t.Fatalf("apps = %+v, %v", apps, err)
	}
	cas, err := c.ListCAs(ctx, "p9")
	if err != nil || len(cas) != 1 || cas[0].NotAfter.Year() != 2030 {
		t.Fatalf("cas = %+v, %v", cas, err)
	}
	for _, p := range []string{"/api/v1/cert-manager/certificates/c1", "/api/v1/cert-manager/certificates/c1/certificate", "/api/v1/cert-manager/certificate-profiles", "/api/v1/cert-manager/alerts", "/api/v1/cert-manager/applications"} {
		if seen[p] != "p9" {
			t.Errorf("%s: projectId = %q, want p9 (the server otherwise picks the org's default project)", p, seen[p])
		}
	}
}

func TestPamCalls(t *testing.T) {
	var accountsQuery string
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("PAM listing used %s", r.Method)
		}
		switch r.URL.Path {
		case "/api/v1/pam/folders":
			writeJSON(w, 200, map[string]any{"folders": []map[string]any{{"id": "f", "name": "db", "accountCount": 2}}})
		case "/api/v1/pam/accounts":
			accountsQuery = r.URL.RawQuery
			writeJSON(w, 200, map[string]any{"accounts": []map[string]any{{"id": "a", "name": "admin", "accountType": "postgres", "isAccessible": false, "accessibilityIssues": []string{"missing-gateway"}, "grantExpiresAt": nil}}})
		case "/api/v1/pam/sessions":
			off := r.URL.Query().Get("offset")
			n := 100
			if off == "100" {
				n = 1
			}
			ss := make([]map[string]any, n)
			for i := range ss {
				ss[i] = map[string]any{"id": "s", "accountName": "admin", "status": "ended", "endedAt": nil}
			}
			writeJSON(w, 200, map[string]any{"sessions": ss, "totalCount": 101})
		default:
			routeNotFound(w, r)
		}
	}), nil)
	ctx := context.Background()
	fs, err := c.ListPamFolders(ctx)
	if err != nil || len(fs) != 1 || fs[0].AccountCount != 2 {
		t.Fatalf("folders = %+v, %v", fs, err)
	}
	as, err := c.ListPamAccounts(ctx, "f")
	if err != nil || len(as) != 1 || as[0].IsAccessible || as[0].AccessibilityIssues[0] != "missing-gateway" {
		t.Fatalf("accounts = %+v, %v", as, err)
	}
	if accountsQuery != "folderId=f" {
		t.Fatalf("accounts query = %q", accountsQuery)
	}
	ss, err := c.ListPamSessions(ctx)
	if err != nil || len(ss) != 101 || !ss[0].EndedAt.IsZero() {
		t.Fatalf("sessions = %d, %v", len(ss), err)
	}
}
