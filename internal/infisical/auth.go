package infisical

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Authenticator supplies bearer tokens.
type Authenticator interface {
	// Token returns a valid access token, logging in if needed. c is the
	// client making the request, for authenticators that call Infisical.
	Token(ctx context.Context, c *Client) (string, error)
	// Invalidate drops any cached token after the server rejected it.
	Invalidate()
	// Method names the auth method for display, e.g. "universal-auth".
	Method() string
}

// StaticToken uses a fixed access token: a machine identity token (Token
// Auth) or a user JWT.
type StaticToken struct{ Value string }

// Token implements Authenticator.
func (s StaticToken) Token(context.Context, *Client) (string, error) {
	if s.Value == "" {
		return "", errors.New("no access token configured")
	}
	return s.Value, nil
}

// Invalidate implements Authenticator. A static token cannot be refreshed.
func (StaticToken) Invalidate() {}

// Method implements Authenticator.
func (StaticToken) Method() string { return "token" }

// UniversalAuth logs in as a machine identity with a client ID and secret.
type UniversalAuth struct {
	ClientID     string
	ClientSecret string
	OrgSlug      string // optional; defaults to the identity's own org

	mu      sync.Mutex
	token   string
	expires time.Time
}

// Method implements Authenticator.
func (*UniversalAuth) Method() string { return "universal-auth" }

// Invalidate implements Authenticator.
func (u *UniversalAuth) Invalidate() {
	u.mu.Lock()
	u.token = ""
	u.mu.Unlock()
}

// Token implements Authenticator. It logs in again shortly before the token
// expires, rather than renewing, so it keeps working past accessTokenMaxTTL.
func (u *UniversalAuth) Token(ctx context.Context, c *Client) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.token != "" && time.Now().Before(u.expires) {
		return u.token, nil
	}
	if u.ClientID == "" || u.ClientSecret == "" {
		return "", errors.New("universal auth needs a client ID and client secret")
	}
	body := map[string]string{"clientId": u.ClientID, "clientSecret": u.ClientSecret}
	if u.OrgSlug != "" {
		body["organizationSlug"] = u.OrgSlug
	}
	buf, _ := json.Marshal(body)
	var r struct {
		AccessToken string `json:"accessToken"`
		ExpiresIn   int    `json:"expiresIn"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/auth/universal-auth/login", nil, bytes.NewReader(buf), "", &r)
	if err != nil {
		return "", fmt.Errorf("universal auth login: %w", err)
	}
	if r.AccessToken == "" {
		return "", errors.New("universal auth login: empty access token")
	}
	ttl := time.Duration(r.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	// Refresh at 90% of the TTL so long-lived sessions never hit a 401.
	u.token, u.expires = r.AccessToken, time.Now().Add(ttl*9/10)
	return u.token, nil
}

// CLIToken borrows the session of a user logged in with the Infisical CLI
// (`infisical login`) by running `infisical user get token --plain`.
type CLIToken struct {
	Command string // path to the infisical binary; default "infisical"
	Domain  string // passed as --domain when set (the API URL, e.g. https://host/api)

	mu    sync.Mutex
	token string
}

// Method implements Authenticator.
func (*CLIToken) Method() string { return "infisical-cli" }

// Invalidate implements Authenticator.
func (t *CLIToken) Invalidate() {
	t.mu.Lock()
	t.token = ""
	t.mu.Unlock()
}

// Token implements Authenticator.
func (t *CLIToken) Token(ctx context.Context, _ *Client) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.token != "" && !jwtExpired(t.token, time.Minute) {
		return t.token, nil
	}
	bin := t.Command
	if bin == "" {
		bin = "infisical"
	}
	args := []string{"user", "get", "token", "--plain", "--silent"}
	if t.Domain != "" {
		args = append(args, "--domain", t.Domain)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("infisical CLI token (run `infisical login` first): %s", msg)
	}
	tok := strings.TrimSpace(string(out))
	if strings.Count(tok, ".") != 2 {
		return "", errors.New("infisical CLI did not print a token; run `infisical login` first")
	}
	t.token = tok
	return tok, nil
}

type jwtClaims struct {
	AuthTokenType  string `json:"authTokenType"`
	UserID         string `json:"userId"`
	IdentityID     string `json:"identityId"`
	IdentityName   string `json:"identityName"`
	OrganizationID string `json:"organizationId"`
	Email          string `json:"email"`
	Exp            int64  `json:"exp"`
}

// parseJWT decodes (without verifying) a JWT payload.
func parseJWT(tok string) (jwtClaims, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return jwtClaims{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return jwtClaims{}, false
	}
	var c jwtClaims
	if json.Unmarshal(raw, &c) != nil {
		return jwtClaims{}, false
	}
	return c, true
}

func jwtExpired(tok string, skew time.Duration) bool {
	c, ok := parseJWT(tok)
	if !ok || c.Exp == 0 {
		return false
	}
	return time.Now().Add(skew).After(time.Unix(c.Exp, 0))
}

func identityFromJWT(tok string) Identity {
	c, ok := parseJWT(tok)
	if !ok {
		return Identity{}
	}
	switch {
	case c.IdentityID != "":
		return Identity{Kind: "identity", ID: c.IdentityID, Name: c.IdentityName, OrgID: c.OrganizationID}
	case c.UserID != "":
		return Identity{Kind: "user", ID: c.UserID, Name: c.Email, OrgID: c.OrganizationID}
	}
	return Identity{}
}
