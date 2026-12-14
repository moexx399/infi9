package infisical

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func jwt(claims map[string]any) string {
	b, _ := json.Marshal(claims)
	return "eyJhbGciOiJIUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(b) + ".sig"
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func routeNotFound(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 404, map[string]any{"message": fmt.Sprintf("Route %s:%s not found", r.Method, r.URL.Path), "error": "Not Found", "statusCode": 404})
}

func newTestClient(t *testing.T, h http.Handler, auth Authenticator) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	if auth == nil {
		auth = StaticToken{Value: "tok"}
	}
	c, err := New(Options{Host: srv.URL, Auth: auth})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"":                                       CloudUS,
		"us":                                     CloudUS,
		"EU":                                     CloudEU,
		"infisical.example.com":                  "https://infisical.example.com",
		"https://infisical.example.com/":         "https://infisical.example.com",
		"https://x.example.com/api":              "https://x.example.com",
		"http://localhost:8080/api/":             "http://localhost:8080",
		"https://corp.example.com/infisical/api": "https://corp.example.com/infisical",
	}
	for in, want := range cases {
		got, err := NormalizeHost(in)
		if err != nil || got != want {
			t.Errorf("NormalizeHost(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := NormalizeHost("ftp://x"); err == nil {
		t.Error("ftp scheme accepted")
	}
}

func TestPaths(t *testing.T) {
	cases := map[string]string{"": "/", "/": "/", "a/b/": "/a/b", "//a//b": "/a/b", "/a/../b": "/b", "/..": "/"}
	for in, want := range cases {
		if got := CleanPath(in); got != want {
			t.Errorf("CleanPath(%q) = %q, want %q", in, got, want)
		}
	}
	if got := JoinPath("/a", "b"); got != "/a/b" {
		t.Errorf("JoinPath = %q", got)
	}
	if got := ParentPath("/a/b"); got != "/a" {
		t.Errorf("ParentPath = %q", got)
	}
}

func TestListSecretsNeverRequestsValues(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v4/secrets" {
			routeNotFound(w, r)
			return
		}
		q := r.URL.Query()
		for k, want := range map[string]string{"projectId": "p1", "environment": "prod", "secretPath": "/a/b", "viewSecretValue": "false", "includeImports": "false", "recursive": "false"} {
			if got := q.Get(k); got != want {
				t.Errorf("query %s = %q, want %q", k, got, want)
			}
		}
		if got := r.Header.Get("Authorization"); got != "Bearer tok" {
			t.Errorf("Authorization = %q", got)
		}
		writeJSON(w, 200, map[string]any{"secrets": []map[string]any{
			{"id": "s1", "secretKey": "B", "secretValue": "<hidden-by-infisical>", "version": 2, "type": "shared", "secretValueHidden": true},
			{"id": "s2", "secretKey": "A", "secretValue": "leak", "version": 1, "type": "shared"},
			{"id": "s3", "secretKey": "A", "secretValue": "mine", "version": 1, "type": "personal"},
		}})
	}), nil)
	secrets, err := c.ListSecrets(context.Background(), "p1", "prod", "a/b/")
	if err != nil {
		t.Fatal(err)
	}
	if len(secrets) != 2 {
		t.Fatalf("got %d secrets, want 2 (personal overrides dropped)", len(secrets))
	}
	for _, s := range secrets {
		if s.Value != "" {
			t.Errorf("%s: value %q kept from a list call", s.Key, s.Value)
		}
	}
}

func TestGetSecretAndNotFound(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v4/secrets/DB_URL":
			if r.URL.Query().Get("type") != "shared" || r.URL.Query().Get("expandSecretReferences") != "true" {
				t.Errorf("query = %v", r.URL.Query())
			}
			writeJSON(w, 200, map[string]any{"secret": map[string]any{"_id": "legacy", "secretKey": "DB_URL", "secretValue": "postgres://x", "version": 3}})
		case "/api/v4/secrets/NOPE":
			writeJSON(w, 404, map[string]any{"message": "Secret with name 'NOPE' not found", "statusCode": 404})
		default:
			routeNotFound(w, r)
		}
	}), nil)
	s, err := c.GetSecret(context.Background(), "p", "dev", "/", "DB_URL")
	if err != nil || s.Value != "postgres://x" || s.ID != "legacy" || s.Version != 3 {
		t.Fatalf("GetSecret = %+v, %v", s, err)
	}
	_, err = c.GetSecret(context.Background(), "p", "dev", "/", "NOPE")
	if !IsNotFound(err) || routeMissing(err) {
		t.Fatalf("err = %v, want a resource 404", err)
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Fatalf("err = %v", err)
	}
}

func TestLegacyFallbacks(t *testing.T) {
	var hits []string
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.URL.Path)
		q := r.URL.Query()
		switch r.URL.Path {
		case "/api/v1/workspace":
			writeJSON(w, 200, map[string]any{"workspaces": []map[string]any{{"_id": "w1", "name": "old", "environments": []map[string]any{{"slug": "dev", "name": "Dev"}}}}})
		case "/api/v1/folders":
			if q.Get("workspaceId") != "w1" {
				t.Errorf("v1 folders workspaceId = %q", q.Get("workspaceId"))
			}
			writeJSON(w, 200, map[string]any{"folders": []map[string]any{{"id": "f", "name": "sub"}}})
		case "/api/v3/secrets/raw":
			if q.Get("workspaceId") != "w1" {
				t.Errorf("v3 secrets workspaceId = %q", q.Get("workspaceId"))
			}
			writeJSON(w, 200, map[string]any{"secrets": []map[string]any{{"_id": "s", "secretKey": "K", "secretValue": "v", "type": "shared"}}})
		default:
			routeNotFound(w, r)
		}
	}), nil)
	ctx := context.Background()
	ps, err := c.ListProjects(ctx)
	if err != nil || len(ps) != 1 || ps[0].ID != "w1" || len(ps[0].Environments) != 1 {
		t.Fatalf("ListProjects = %+v, %v", ps, err)
	}
	fs, err := c.ListFolders(ctx, "w1", "dev", "/")
	if err != nil || len(fs) != 1 {
		t.Fatalf("ListFolders = %+v, %v", fs, err)
	}
	ss, err := c.ListSecrets(ctx, "w1", "dev", "/")
	if err != nil || len(ss) != 1 || ss[0].ID != "s" || ss[0].Value != "" {
		t.Fatalf("ListSecrets = %+v, %v", ss, err)
	}
	want := []string{"/api/v1/projects", "/api/v1/workspace", "/api/v2/folders", "/api/v1/folders", "/api/v4/secrets", "/api/v3/secrets/raw"}
	if strings.Join(hits, ",") != strings.Join(want, ",") {
		t.Fatalf("hits = %v", hits)
	}
}

func TestListProjectsPagesAndFiltersTypes(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		off := r.URL.Query().Get("offset")
		var ps []map[string]any
		switch off {
		case "":
			ps = []map[string]any{{"id": "1", "name": "a", "type": "secret-manager"}, {"id": "2", "name": "agents", "type": "agent-vault"}}
		case "2":
			ps = []map[string]any{{"id": "3", "name": "c", "type": "cert-manager"}, {"id": "4", "name": "p", "type": "pam"}}
		default:
			t.Errorf("unexpected offset %q", off)
		}
		writeJSON(w, 200, map[string]any{"projects": ps, "totalCount": 4})
	}), nil)
	ps, err := c.ListProjects(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 3 || ps[0].ID != "1" || ps[1].ID != "3" || ps[2].ID != "4" {
		t.Fatalf("projects = %+v", ps)
	}
}

func TestUniversalAuthLoginCachesAndRetriesOnTokenError(t *testing.T) {
	var logins, calls atomic.Int32
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/universal-auth/login":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["clientId"] != "id" || body["clientSecret"] != "secret" || body["organizationSlug"] != "acme" {
				writeJSON(w, 401, map[string]any{"message": "bad creds"})
				return
			}
			n := logins.Add(1)
			writeJSON(w, 200, map[string]any{"accessToken": fmt.Sprintf("t%d", n), "expiresIn": 7200, "tokenType": "Bearer"})
		case "/api/v1/projects":
			calls.Add(1)
			// The first token is "revoked" after one use.
			// Infisical Cloud answers with 403 TokenError, not 401.
			if r.Header.Get("Authorization") == "Bearer t1" && calls.Load() > 1 {
				writeJSON(w, 403, map[string]any{"statusCode": 403, "message": "invalid token", "error": "TokenError"})
				return
			}
			writeJSON(w, 200, map[string]any{"projects": []any{}, "totalCount": 0})
		default:
			routeNotFound(w, r)
		}
	}), &UniversalAuth{ClientID: "id", ClientSecret: "secret", OrgSlug: "acme"})
	ctx := context.Background()
	if err := c.Login(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListProjects(ctx); err != nil {
		t.Fatal(err)
	}
	if logins.Load() != 1 {
		t.Fatalf("logins = %d, want cached token", logins.Load())
	}
	if _, err := c.ListProjects(ctx); err != nil {
		t.Fatalf("after revocation: %v", err)
	}
	if logins.Load() != 2 {
		t.Fatalf("logins = %d, want re-login after 401", logins.Load())
	}
}

func TestUniversalAuthBadCredentials(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 401, map[string]any{"message": "Invalid credentials"})
	}), &UniversalAuth{ClientID: "id", ClientSecret: "wrong"})
	err := c.Login(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Invalid credentials") {
		t.Fatalf("err = %v", err)
	}
}

func TestWhoamiMachineIdentity(t *testing.T) {
	tok := jwt(map[string]any{"identityId": "id-1", "authTokenType": "identityAccessToken"})
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/identities/details" {
			routeNotFound(w, r)
			return
		}
		writeJSON(w, 200, map[string]any{"identityDetails": map[string]any{"organization": map[string]any{"id": "o", "name": "Acme", "slug": "acme"}}})
	}), StaticToken{Value: tok})
	id, err := c.Whoami(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if id.Kind != "identity" || id.ID != "id-1" || id.OrgName != "Acme" {
		t.Fatalf("Whoami = %+v", id)
	}
}

func TestWhoamiUser(t *testing.T) {
	tok := jwt(map[string]any{"userId": "u-1", "organizationId": "o-1", "authTokenType": "accessToken"})
	c := newTestClient(t, http.NotFoundHandler(), StaticToken{Value: tok})
	id, _ := c.Whoami(context.Background())
	if id.Kind != "user" || id.ID != "u-1" || id.OrgID != "o-1" {
		t.Fatalf("Whoami = %+v", id)
	}
}

func TestErrorsDoNotLeakTokens(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 403, map[string]any{"message": "You are not allowed to read secrets", "error": "PermissionDenied"})
	}), StaticToken{Value: "super-secret-token"})
	_, err := c.ListSecrets(context.Background(), "p", "prod", "/")
	if !IsForbidden(err) {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "super-secret-token") {
		t.Fatal("token in error message")
	}
}

func TestOIDCAuthFetchesFreshJWTOnEveryLogin(t *testing.T) {
	var logins, calls, jwts atomic.Int32
	var lastJWT atomic.Value
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/oidc-auth/login":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["identityId"] != "mi-1" || body["organizationSlug"] != "acme" || body["jwt"] != lastJWT.Load() {
				writeJSON(w, 401, map[string]any{"message": "Unauthorized"})
				return
			}
			n := logins.Add(1)
			writeJSON(w, 200, map[string]any{"accessToken": fmt.Sprintf("t%d", n), "expiresIn": 7200, "accessTokenMaxTTL": 7200, "tokenType": "Bearer"})
		case "/api/v1/projects":
			if r.Header.Get("Authorization") == "Bearer t1" && calls.Add(1) > 1 {
				writeJSON(w, 403, map[string]any{"statusCode": 403, "message": "invalid token", "error": "TokenError"})
				return
			}
			writeJSON(w, 200, map[string]any{"projects": []any{}, "totalCount": 0})
		default:
			routeNotFound(w, r)
		}
	}), &OIDCAuth{IdentityID: "mi-1", OrgSlug: "acme", JWT: func(context.Context) (string, error) {
		tok := jwt(map[string]any{"sub": "system:serviceaccount:ops:infi9", "n": jwts.Add(1), "exp": time.Now().Add(time.Hour).Unix()})
		lastJWT.Store(tok)
		return tok + "\n", nil
	}})
	ctx := context.Background()
	if err := c.Login(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListProjects(ctx); err != nil {
		t.Fatal(err)
	}
	if logins.Load() != 1 || jwts.Load() != 1 {
		t.Fatalf("logins = %d, jwts = %d, want cached token", logins.Load(), jwts.Load())
	}
	if _, err := c.ListProjects(ctx); err != nil {
		t.Fatalf("after revocation: %v", err)
	}
	if logins.Load() != 2 || jwts.Load() != 2 {
		t.Fatalf("logins = %d, jwts = %d, want a re-login with a fresh JWT", logins.Load(), jwts.Load())
	}
}

func TestOIDCAuthRejectsBadJWTsBeforeCallingTheServer(t *testing.T) {
	var hits atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); routeNotFound(w, r) })
	expired := jwt(map[string]any{"exp": time.Now().Add(-time.Hour).Unix()})
	for name, tc := range map[string]struct {
		src  func(context.Context) (string, error)
		want string
	}{
		"expired":   {func(context.Context) (string, error) { return expired, nil }, "expired at"},
		"not a jwt": {func(context.Context) (string, error) { return "hello", nil }, "did not return a JWT"},
		"source":    {func(context.Context) (string, error) { return "", errors.New("read auth.jwtFile: no such file") }, "no such file"},
	} {
		c := newTestClient(t, h, &OIDCAuth{IdentityID: "mi-1", JWT: tc.src})
		err := c.Login(context.Background())
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), expired) {
			t.Errorf("%s: error leaks the JWT", name)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("server called %d times", hits.Load())
	}
}

func TestOIDCAuthServerRejection(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 404, map[string]any{"statusCode": 404, "message": "OIDC auth method not found for identity, did you configure OIDC auth?", "error": "NotFound"})
	}), &OIDCAuth{IdentityID: "mi-1", JWT: func(context.Context) (string, error) { return jwt(map[string]any{"sub": "x"}), nil }})
	err := c.Login(context.Background())
	if err == nil || !strings.Contains(err.Error(), "oidc auth login") || !strings.Contains(err.Error(), "did you configure OIDC auth") {
		t.Fatalf("err = %v", err)
	}
}
