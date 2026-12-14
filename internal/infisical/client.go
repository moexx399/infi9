package infisical

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Well-known Infisical Cloud hosts.
const (
	CloudUS = "https://app.infisical.com"
	CloudEU = "https://eu.infisical.com"
)

// NormalizeHost turns user input into a base URL without a trailing slash or
// /api suffix. "us"/"cloud" and "eu" are shorthands for Infisical Cloud, and a
// bare hostname gets https://.
func NormalizeHost(h string) (string, error) {
	h = strings.TrimSpace(h)
	switch strings.ToLower(h) {
	case "", "us", "cloud", "app.infisical.com":
		return CloudUS, nil
	case "eu", "eu.infisical.com":
		return CloudEU, nil
	}
	if !strings.Contains(h, "://") {
		h = "https://" + h
	}
	u, err := url.Parse(h)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid Infisical host %q", h)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("invalid Infisical host %q: scheme must be http or https", h)
	}
	u.Path = strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/api")
	u.RawQuery, u.Fragment = "", ""
	return strings.TrimRight(u.String(), "/"), nil
}

// TLSOptions configures transport security for self-hosted instances.
type TLSOptions struct {
	CAFile             string // extra PEM CA bundle, e.g. an internal CA
	InsecureSkipVerify bool
}

// Options configures a Client.
type Options struct {
	Host      string // base URL; see NormalizeHost
	Auth      Authenticator
	TLS       TLSOptions
	Timeout   time.Duration // per request; default 30s
	UserAgent string
	Logger    *slog.Logger // request log (method, path, status, duration only)
}

// Client is the HTTP implementation of API.
type Client struct {
	host    string
	http    *http.Client
	auth    Authenticator
	ua      string
	log     *slog.Logger
	mu      sync.Mutex
	latency time.Duration
}

// APIError is a non-2xx response from Infisical.
type APIError struct {
	Method  string
	Path    string
	Status  int
	Message string
	Kind    string // Infisical's "error" field, e.g. "TokenError"
}

func (e *APIError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("%s %s: %d %s", e.Method, e.Path, e.Status, msg)
}

// IsNotFound reports whether err is an HTTP 404 from Infisical.
func IsNotFound(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == http.StatusNotFound
}

// IsForbidden reports whether err is a permission error (HTTP 403 that is
// not about the token itself).
func IsForbidden(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == http.StatusForbidden && !tokenRejected(err)
}

// IsTokenRejected reports whether the server refused the access token.
func IsTokenRejected(err error) bool { return tokenRejected(err) }

// tokenRejected reports whether the server refused the access token itself:
// a 401, or the 403 "TokenError" Infisical sends for invalid/expired tokens.
func tokenRejected(err error) bool {
	var ae *APIError
	if !errors.As(err, &ae) {
		return false
	}
	return ae.Status == http.StatusUnauthorized || (ae.Status == http.StatusForbidden && ae.Kind == "TokenError")
}

// routeMissing reports whether the server does not have the route at all
// (an older self-hosted release), as opposed to a 404 for a missing resource.
func routeMissing(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == http.StatusNotFound &&
		strings.HasPrefix(ae.Message, "Route ")
}

// New builds a client. It does not contact the server.
func New(opts Options) (*Client, error) {
	host, err := NormalizeHost(opts.Host)
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if opts.TLS.CAFile != "" || opts.TLS.InsecureSkipVerify {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: opts.TLS.InsecureSkipVerify} //nolint:gosec // opt-in for self-hosted
		if opts.TLS.CAFile != "" {
			pem, err := os.ReadFile(opts.TLS.CAFile)
			if err != nil {
				return nil, fmt.Errorf("read CA file: %w", err)
			}
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("no certificates found in %s", opts.TLS.CAFile)
			}
			cfg.RootCAs = pool
		}
		tr.TLSClientConfig = cfg
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	ua := opts.UserAgent
	if ua == "" {
		ua = "infi9"
	}
	if opts.Auth == nil {
		return nil, errors.New("no authenticator configured")
	}
	log := opts.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Client{
		host: host,
		http: &http.Client{Transport: tr, Timeout: timeout},
		auth: opts.Auth,
		ua:   ua,
		log:  log,
	}, nil
}

// Host implements API.
func (c *Client) Host() string { return c.host }

// Latency implements API.
func (c *Client) Latency() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.latency
}

// Login authenticates eagerly so that credential problems surface at startup.
func (c *Client) Login(ctx context.Context) error {
	_, err := c.auth.Token(ctx, c)
	return err
}

// get performs an authenticated GET and decodes the JSON response into out.
// When the token is rejected it drops the cached token and retries once.
func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	for attempt := 0; ; attempt++ {
		tok, err := c.auth.Token(ctx, c)
		if err != nil {
			return err
		}
		err = c.do(ctx, http.MethodGet, path, q, nil, tok, out)
		if attempt == 0 && tokenRejected(err) {
			c.auth.Invalidate()
			continue
		}
		return err
	}
}

// do sends one request. token may be empty for unauthenticated calls (login).
func (c *Client) do(ctx context.Context, method, path string, q url.Values, body io.Reader, token string, out any) error {
	u := c.host + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.ua)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	start := time.Now()
	resp, err := c.http.Do(req)
	elapsed := time.Since(start)
	c.mu.Lock()
	c.latency = elapsed
	c.mu.Unlock()
	if err != nil {
		c.log.Debug("request failed", "method", method, "path", path, "duration", elapsed, "err", err)
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	c.log.Debug("request", "method", method, "path", path, "status", resp.StatusCode, "duration", elapsed)
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return fmt.Errorf("%s %s: read body: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Message string `json:"message"`
			Error   string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		msg := e.Message
		if msg == "" {
			msg = e.Error
		}
		return &APIError{Method: method, Path: path, Status: resp.StatusCode, Message: msg, Kind: e.Error}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s %s: decode response: %w", method, path, err)
	}
	return nil
}

// Whoami implements API. Machine identities can read their org from
// /identities/details; for everyone else the token claims are used.
func (c *Client) Whoami(ctx context.Context) (Identity, error) {
	tok, err := c.auth.Token(ctx, c)
	if err != nil {
		return Identity{}, err
	}
	id := identityFromJWT(tok)
	if id.Kind == "identity" {
		var r struct {
			IdentityDetails struct {
				Organization struct {
					ID   string `json:"id"`
					Name string `json:"name"`
					Slug string `json:"slug"`
				} `json:"organization"`
			} `json:"identityDetails"`
		}
		if err := c.get(ctx, "/api/v1/identities/details", nil, &r); err == nil {
			o := r.IdentityDetails.Organization
			id.OrgID, id.OrgName, id.OrgSlug = o.ID, o.Name, o.Slug
		}
	}
	return id, nil
}

// ListProjects implements API. Only project types infi9 has views for are
// returned (secret manager, certificate manager and PAM).
func (c *Client) ListProjects(ctx context.Context) ([]Project, error) {
	var all []Project
	for {
		var r struct {
			Projects   []Project `json:"projects"`
			TotalCount int       `json:"totalCount"`
		}
		q := url.Values{}
		if len(all) > 0 {
			q.Set("offset", strconv.Itoa(len(all)))
		}
		err := c.get(ctx, "/api/v1/projects", q, &r)
		if routeMissing(err) {
			return c.listWorkspacesLegacy(ctx)
		}
		if err != nil {
			return nil, err
		}
		all = append(all, r.Projects...)
		if len(r.Projects) == 0 || r.TotalCount <= len(all) {
			break
		}
	}
	out := all[:0]
	for _, p := range all {
		p.fixID()
		if SupportedProjectType(p.Type) {
			out = append(out, p)
		}
	}
	return out, nil
}

func (c *Client) listWorkspacesLegacy(ctx context.Context) ([]Project, error) {
	var r struct {
		Workspaces []Project `json:"workspaces"`
	}
	if err := c.get(ctx, "/api/v1/workspace", nil, &r); err != nil {
		return nil, err
	}
	for i := range r.Workspaces {
		r.Workspaces[i].fixID()
	}
	return r.Workspaces, nil
}

func (p *Project) fixID() {
	if p.ID == "" {
		p.ID = p.LegacyID
	}
}

// GetProject implements API.
func (c *Client) GetProject(ctx context.Context, projectID string) (Project, error) {
	var r struct {
		Project   Project `json:"project"`
		Workspace Project `json:"workspace"`
	}
	err := c.get(ctx, "/api/v1/projects/"+url.PathEscape(projectID), nil, &r)
	if routeMissing(err) {
		err = c.get(ctx, "/api/v1/workspace/"+url.PathEscape(projectID), nil, &r)
		r.Project = r.Workspace
	}
	if err != nil {
		return Project{}, err
	}
	r.Project.fixID()
	return r.Project, nil
}

// ListFolders implements API.
func (c *Client) ListFolders(ctx context.Context, projectID, env, path string) ([]Folder, error) {
	var r struct {
		Folders []Folder `json:"folders"`
	}
	q := url.Values{"projectId": {projectID}, "environment": {env}, "path": {CleanPath(path)}}
	err := c.get(ctx, "/api/v2/folders", q, &r)
	if routeMissing(err) {
		q = url.Values{"workspaceId": {projectID}, "environment": {env}, "path": {CleanPath(path)}}
		err = c.get(ctx, "/api/v1/folders", q, &r)
	}
	return r.Folders, err
}

type secretsResponse struct {
	Secrets []Secret `json:"secrets"`
}

// ListSecrets implements API.
func (c *Client) ListSecrets(ctx context.Context, projectID, env, path string) ([]Secret, error) {
	var r secretsResponse
	q := url.Values{
		"projectId":                {projectID},
		"environment":              {env},
		"secretPath":               {CleanPath(path)},
		"viewSecretValue":          {"false"},
		"expandSecretReferences":   {"false"},
		"recursive":                {"false"},
		"includeImports":           {"false"},
		"includePersonalOverrides": {"false"},
	}
	err := c.get(ctx, "/api/v4/secrets", q, &r)
	if routeMissing(err) {
		q = url.Values{
			"workspaceId":     {projectID},
			"environment":     {env},
			"secretPath":      {CleanPath(path)},
			"include_imports": {"false"},
		}
		err = c.get(ctx, "/api/v3/secrets/raw", q, &r)
	}
	if err != nil {
		return nil, err
	}
	out := r.Secrets[:0]
	for _, s := range r.Secrets {
		if s.Type == "personal" {
			continue
		}
		s.fixID()
		s.Value = "" // never keep values from list calls
		out = append(out, s)
	}
	return out, nil
}

func (s *Secret) fixID() {
	if s.ID == "" {
		s.ID = s.LegacyID
	}
}

// GetSecret implements API. Secret references are expanded.
func (c *Client) GetSecret(ctx context.Context, projectID, env, path, name string) (Secret, error) {
	var r struct {
		Secret Secret `json:"secret"`
	}
	q := url.Values{
		"projectId":              {projectID},
		"environment":            {env},
		"secretPath":             {CleanPath(path)},
		"type":                   {"shared"},
		"viewSecretValue":        {"true"},
		"expandSecretReferences": {"true"},
		"includeImports":         {"false"},
	}
	err := c.get(ctx, "/api/v4/secrets/"+url.PathEscape(name), q, &r)
	if routeMissing(err) {
		q = url.Values{
			"workspaceId":     {projectID},
			"environment":     {env},
			"secretPath":      {CleanPath(path)},
			"type":            {"shared"},
			"include_imports": {"false"},
		}
		err = c.get(ctx, "/api/v3/secrets/raw/"+url.PathEscape(name), q, &r)
	}
	r.Secret.fixID()
	return r.Secret, err
}

// ListImports implements API.
func (c *Client) ListImports(ctx context.Context, projectID, env, path string) ([]Import, error) {
	var r struct {
		SecretImports []Import `json:"secretImports"`
	}
	q := url.Values{"projectId": {projectID}, "environment": {env}, "path": {CleanPath(path)}}
	err := c.get(ctx, "/api/v2/secret-imports", q, &r)
	if routeMissing(err) {
		q = url.Values{"workspaceId": {projectID}, "environment": {env}, "path": {CleanPath(path)}}
		err = c.get(ctx, "/api/v1/secret-imports", q, &r)
	}
	return r.SecretImports, err
}

// ListTags implements API.
func (c *Client) ListTags(ctx context.Context, projectID string) ([]Tag, error) {
	var r struct {
		Tags []Tag `json:"tags"`
	}
	err := c.get(ctx, "/api/v1/projects/"+url.PathEscape(projectID)+"/tags", nil, &r)
	if routeMissing(err) {
		err = c.get(ctx, "/api/v1/workspace/"+url.PathEscape(projectID)+"/tags", nil, &r)
	}
	return r.Tags, err
}

// CleanPath normalizes a secret path to "/a/b" form.
func CleanPath(p string) string {
	parts := strings.Split(p, "/")
	out := make([]string, 0, len(parts))
	for _, s := range parts {
		switch s {
		case "", ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, s)
		}
	}
	return "/" + strings.Join(out, "/")
}

// JoinPath appends a folder name to a secret path.
func JoinPath(base, name string) string { return CleanPath(base + "/" + name) }

// ParentPath returns the parent of a secret path ("/" for "/").
func ParentPath(p string) string { return CleanPath(p + "/..") }
