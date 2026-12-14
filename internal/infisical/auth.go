package infisical

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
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
	tok, exp, err := machineLogin(ctx, c, "universal auth", "/api/v1/auth/universal-auth/login", body, u.OrgSlug)
	if err != nil {
		return "", err
	}
	u.token, u.expires = tok, exp
	return tok, nil
}

// OIDCAuth logs in as a machine identity with OIDC Auth: a JWT issued by an
// external OIDC provider (Kubernetes service account, GitHub Actions, GitLab
// CI, a cloud workload identity...) is exchanged for an access token.
type OIDCAuth struct {
	IdentityID string
	OrgSlug    string // optional; defaults to the identity's own org
	// JWT returns the provider's token. It is called on every login, so a
	// rotating source (a projected token file, a command) stays fresh.
	JWT func(ctx context.Context) (string, error)

	mu      sync.Mutex
	token   string
	expires time.Time
}

// Method implements Authenticator.
func (*OIDCAuth) Method() string { return "oidc-auth" }

// Invalidate implements Authenticator.
func (o *OIDCAuth) Invalidate() {
	o.mu.Lock()
	o.token = ""
	o.mu.Unlock()
}

// Token implements Authenticator. Like UniversalAuth it logs in again at 90%
// of the access token TTL, fetching a fresh JWT each time.
func (o *OIDCAuth) Token(ctx context.Context, c *Client) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.token != "" && time.Now().Before(o.expires) {
		return o.token, nil
	}
	if o.IdentityID == "" {
		return "", errors.New("oidc auth needs a machine identity ID")
	}
	if o.JWT == nil {
		return "", errors.New("oidc auth needs a JWT source")
	}
	jwt, err := o.JWT(ctx)
	if err != nil {
		return "", fmt.Errorf("oidc auth: %w", err)
	}
	jwt = strings.TrimSpace(jwt)
	if strings.Count(jwt, ".") != 2 {
		return "", errors.New("oidc auth: the configured JWT source did not return a JWT")
	}
	if cl, ok := parseJWT(jwt); ok && cl.Exp != 0 && time.Now().After(time.Unix(cl.Exp, 0)) {
		return "", fmt.Errorf("oidc auth: the JWT expired at %s; get a fresh one from your OIDC provider", time.Unix(cl.Exp, 0).Format(time.RFC3339))
	}
	body := map[string]string{"identityId": o.IdentityID, "jwt": jwt}
	tok, exp, err := machineLogin(ctx, c, "oidc auth", "/api/v1/auth/oidc-auth/login", body, o.OrgSlug)
	if err != nil {
		return "", err
	}
	o.token, o.expires = tok, exp
	return tok, nil
}

// machineLogin posts a machine identity login and returns the access token
// with the time to log in again (90% of its TTL).
func machineLogin(ctx context.Context, c *Client, label, path string, body map[string]string, orgSlug string) (string, time.Time, error) {
	if orgSlug != "" {
		body["organizationSlug"] = orgSlug
	}
	buf, _ := json.Marshal(body)
	var r struct {
		AccessToken string `json:"accessToken"`
		ExpiresIn   int    `json:"expiresIn"`
	}
	if err := c.do(ctx, http.MethodPost, path, nil, bytes.NewReader(buf), "", &r); err != nil {
		return "", time.Time{}, fmt.Errorf("%s login: %w", label, err)
	}
	if r.AccessToken == "" {
		return "", time.Time{}, fmt.Errorf("%s login: empty access token", label)
	}
	ttl := time.Duration(r.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	// Refresh at 90% of the TTL so long-lived sessions never hit a 401.
	return r.AccessToken, time.Now().Add(ttl * 9 / 10), nil
}

// CLIToken borrows the session of a user logged in with the Infisical CLI
// (`infisical login`) by running `infisical user get token --plain`.
type CLIToken struct {
	Command string // path to the infisical binary; default "infisical"
	Domain  string // passed as --domain when set (the API URL, e.g. https://host/api)
	// Profile is the CLI login profile to use (--profile). When empty and
	// INFISICAL_PROFILE is unset, the one profile logged in to Domain is
	// picked if the CLI's default profile belongs to another instance.
	Profile string
	// ConfigFile is the CLI's config; default ~/.infisical/infisical-config.json.
	ConfigFile string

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
	cfg, cfgErr := t.readCLIConfig()
	profile, domain := t.Profile, t.Domain
	if cfgErr == nil && domain != "" {
		profile, domain = cfg.pick(profile, domain)
	}
	args := []string{"user", "get", "token", "--plain", "--silent"}
	if domain != "" {
		args = append(args, "--domain", domain)
	}
	if profile != "" {
		args = append(args, "--profile", profile)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	tok := strings.TrimSpace(string(out))
	if err == nil && strings.Count(tok, ".") == 2 {
		t.token = tok
		return tok, nil
	}
	msg := strings.TrimSpace(stderr.String())
	if msg == "" && err != nil {
		msg = err.Error()
	}
	if msg == "" {
		msg = "it did not print a token"
	}
	if hint := cfg.diagnose(cfgErr, profile, t.Domain); hint != "" {
		return "", fmt.Errorf("infisical CLI token: %s\n%s", firstLine(msg), hint)
	}
	return "", fmt.Errorf("infisical CLI token (run `infisical login` first): %s", msg)
}

// cliConfig is the part of the Infisical CLI's config file infi9 reads:
// profile names and domains only, never the vault passphrase.
type cliConfig struct {
	ActiveProfile      string `json:"activeProfile"`
	LoggedInUserEmail  string `json:"loggedInUserEmail"`
	LoggedInUserDomain string `json:"LoggedInUserDomain"`
	Profiles           []struct {
		Name   string `json:"name"`
		Domain string `json:"domain"`
	} `json:"profiles"`
}

type cliProfile struct{ Name, Domain string }

func (t *CLIToken) readCLIConfig() (cliConfig, error) {
	path := t.ConfigFile
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return cliConfig{}, err
		}
		path = filepath.Join(home, ".infisical", "infisical-config.json")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return cliConfig{}, err
	}
	var c cliConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return cliConfig{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// profiles lists the CLI's logins, including an unmigrated legacy login.
func (c cliConfig) profiles() []cliProfile {
	var ps []cliProfile
	for _, p := range c.Profiles {
		ps = append(ps, cliProfile{p.Name, p.Domain})
	}
	if len(ps) == 0 && c.LoggedInUserEmail != "" {
		ps = append(ps, cliProfile{c.LoggedInUserEmail, c.LoggedInUserDomain})
	}
	return ps
}

func (c cliConfig) active() string {
	if c.ActiveProfile != "" {
		return c.ActiveProfile
	}
	return c.LoggedInUserEmail
}

// pick chooses the profile and the exact --domain spelling. The CLI compares
// --domain with the profile's domain as strings and refuses a mismatch, so
// the profile's own spelling is passed when it is the same instance.
func (c cliConfig) pick(profile, domain string) (string, string) {
	ps := c.profiles()
	if profile == "" && os.Getenv("INFISICAL_PROFILE") == "" {
		var matches []cliProfile
		activeMatches := false
		for _, p := range ps {
			if sameInstance(p.Domain, domain) {
				matches = append(matches, p)
				activeMatches = activeMatches || p.Name == c.active()
			}
		}
		if !activeMatches && len(matches) == 1 {
			profile = matches[0].Name
		}
	}
	name := profile
	if name == "" {
		name = os.Getenv("INFISICAL_PROFILE")
	}
	if name == "" {
		name = c.active()
	}
	for _, p := range ps {
		if p.Name == name && p.Domain != "" && sameInstance(p.Domain, domain) {
			domain = apiURL(p.Domain)
		}
	}
	return profile, domain
}

// diagnose explains a failed `infisical user get token`. CLI v0.45.21
// reports any session problem, including a profile logged in to another
// instance, as "invalid token format".
func (c cliConfig) diagnose(cfgErr error, profile, domain string) string {
	host := strings.TrimSuffix(strings.TrimRight(domain, "/"), "/api")
	login := "infisical login"
	if host != "" {
		login += " --domain " + host
	}
	if cfgErr != nil {
		if errors.Is(cfgErr, os.ErrNotExist) {
			return "The Infisical CLI is not logged in. Run: " + login
		}
		return ""
	}
	ps := c.profiles()
	if len(ps) == 0 {
		return "The Infisical CLI is not logged in. Run: " + login
	}
	var here, elsewhere []string
	for _, p := range ps {
		d := p.Domain
		if d == "" {
			d = "https://app.infisical.com"
		}
		if host == "" || sameInstance(d, host) {
			here = append(here, p.Name)
		} else {
			elsewhere = append(elsewhere, fmt.Sprintf("%q (%s)", p.Name, strings.TrimSuffix(strings.TrimRight(d, "/"), "/api")))
		}
	}
	if len(here) == 0 {
		return fmt.Sprintf("The Infisical CLI has no login for %s; its profiles are for %s. Run: %s --profile <new-name>", host, strings.Join(elsewhere, ", "), login)
	}
	if profile != "" && !contains(here, profile) {
		return fmt.Sprintf("CLI profile %q is not logged in to %s; profiles that are: %s. Set auth.profile to one of them, or run: %s --profile %s", profile, host, strings.Join(here, ", "), login, profile)
	}
	return fmt.Sprintf("The CLI session for %s may have expired or been revoked. Run: %s", host, login)
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return s
}

// apiURL appends /api the way the Infisical CLI does.
func apiURL(domain string) string {
	d := strings.TrimRight(domain, "/")
	if d == "" || strings.HasSuffix(d, "/api") {
		return d
	}
	return d + "/api"
}

// sameInstance compares two Infisical URLs, ignoring case, default ports,
// trailing slashes and the /api suffix.
func sameInstance(a, b string) bool {
	norm := func(raw string) string {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Host == "" {
			return strings.ToLower(raw)
		}
		host, port := strings.ToLower(u.Hostname()), u.Port()
		scheme := strings.ToLower(u.Scheme)
		if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
			port = ""
		}
		if port != "" {
			host += ":" + port
		}
		path := strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/api")
		return scheme + "://" + host + strings.TrimRight(path, "/")
	}
	return a != "" && b != "" && norm(a) == norm(b)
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
