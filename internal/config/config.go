// Package config loads and saves infi9's contexts. Credentials are never
// stored here; see package creds.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Auth methods.
const (
	AuthUniversal = "universal-auth"
	AuthToken     = "token"
	AuthCLI       = "infisical-cli"
	AuthOIDC      = "oidc-auth"
)

// Duration is a time.Duration that reads and writes as "30s" in YAML.
type Duration struct{ time.Duration }

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Value == "" || n.Value == "0" {
		d.Duration = 0
		return nil
	}
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	d.Duration = v
	return nil
}

// MarshalYAML implements yaml.Marshaler.
func (d Duration) MarshalYAML() (any, error) { return d.String(), nil }

// Auth describes how a context logs in. Secrets (client secret, token) are
// read from the environment or the OS keyring, never from this file.
type Auth struct {
	Method           string `yaml:"method"`
	ClientID         string `yaml:"clientId,omitempty"`
	OrganizationSlug string `yaml:"organizationSlug,omitempty"`
	CLIPath          string `yaml:"cliPath,omitempty"`
	// Profile is the Infisical CLI login profile (infisical-cli).
	Profile string `yaml:"profile,omitempty"`
	// IdentityID is the machine identity for oidc-auth.
	IdentityID string `yaml:"identityId,omitempty"`
	// JWTFile and JWTCommand say where oidc-auth gets the OIDC provider's
	// token (at most one). Both are read again on every login. Without
	// either, the JWT comes from INFISICAL_JWT or the OS keyring.
	JWTFile    string `yaml:"jwtFile,omitempty"`
	JWTCommand string `yaml:"jwtCommand,omitempty"`
}

// TLS holds transport options for self-hosted instances.
type TLS struct {
	CAFile             string `yaml:"caFile,omitempty"`
	InsecureSkipVerify bool   `yaml:"insecureSkipVerify,omitempty"`
}

// Context is one Infisical instance + identity, like a kubeconfig context.
type Context struct {
	Name        string `yaml:"name"`
	Host        string `yaml:"host"`
	Auth        Auth   `yaml:"auth"`
	Project     string `yaml:"project,omitempty"`     // ID or slug to open at startup
	Environment string `yaml:"environment,omitempty"` // env slug to open at startup
	Path        string `yaml:"path,omitempty"`
	// Danger marks production contexts: the header turns red.
	Danger bool `yaml:"danger,omitempty"`
	// ReadOnly disables infi9's only write (approving PAM requests).
	ReadOnly bool `yaml:"readOnly,omitempty"`
	TLS      TLS  `yaml:"tls,omitempty"`
}

// KubernetesConfig points infi9 at a cluster running the Infisical operator.
type KubernetesConfig struct {
	// Enabled adds the cluster to :pulse and to report/status by default.
	// :k8s works either way.
	Enabled   bool   `yaml:"enabled,omitempty"`
	Kubectl   string `yaml:"kubectl,omitempty"`   // default "kubectl"
	Context   string `yaml:"context,omitempty"`   // kubeconfig context; default: current
	Namespace string `yaml:"namespace,omitempty"` // default: all namespaces
	// Contexts are more clusters (kubeconfig contexts) for :pulse and the
	// kubernetes report check, besides Context. :kctx switches between any.
	Contexts []string `yaml:"contexts,omitempty"`
	// SecretMetadata lets :xray read Secret names and change times (never
	// data) to find pods still running old values. kubectl receives the
	// full Secret objects from the API server to do so; infi9 does not.
	SecretMetadata bool `yaml:"secretMetadata,omitempty"`
}

// CacheConfig controls the on-disk metadata cache.
type CacheConfig struct {
	Enabled bool     `yaml:"enabled,omitempty"`
	TTL     Duration `yaml:"ttl,omitempty"` // default 5m
}

// Hotkey runs a command-bar line on a key press (k9s hotkeys).
type Hotkey struct {
	Key         string `yaml:"key"`
	Command     string `yaml:"command"`
	Description string `yaml:"description,omitempty"`
}

// Plugin runs an external command for the selection (k9s plugins).
type Plugin struct {
	Name        string   `yaml:"name"`
	Key         string   `yaml:"key"`
	Scopes      []string `yaml:"scopes,omitempty"`
	Command     string   `yaml:"command"`
	Args        []string `yaml:"args,omitempty"`
	Background  bool     `yaml:"background,omitempty"`
	Confirm     bool     `yaml:"confirm,omitempty"`
	Description string   `yaml:"description,omitempty"`
}

// Config is the whole config file.
type Config struct {
	CurrentContext string `yaml:"currentContext,omitempty"`
	// RefreshInterval re-fetches the current view periodically; 0 disables it.
	RefreshInterval Duration `yaml:"refreshInterval,omitempty"`
	// ClipboardClearAfter clears a copied value from the system clipboard
	// after this long, if it is still there; 0 disables it.
	ClipboardClearAfter Duration `yaml:"clipboardClearAfter,omitempty"`
	// ReadOnly applies to every context.
	ReadOnly bool `yaml:"readOnly,omitempty"`
	// Skin is a built-in palette; Colors overrides single slots.
	Skin    string            `yaml:"skin,omitempty"`
	Colors  map[string]string `yaml:"colors,omitempty"`
	Hotkeys []Hotkey          `yaml:"hotkeys,omitempty"`
	// Mouse can be set to false to keep native terminal text selection.
	Mouse *bool `yaml:"mouse,omitempty"`
	// Cache persists project and key-name metadata (never values) on disk
	// so startup and :find are fast. Off by default.
	Cache      CacheConfig      `yaml:"cache,omitempty"`
	Kubernetes KubernetesConfig `yaml:"kubernetes,omitempty"`
	Plugins    []Plugin         `yaml:"plugins,omitempty"`
	Contexts   []Context        `yaml:"contexts"`

	path string
}

// Defaults applied to missing settings.
const DefaultClipboardClear = 30 * time.Second

// DefaultPath is $INFI9_CONFIG, or config.yaml under the XDG config dir
// (%AppData%\infi9 on Windows).
func DefaultPath() string {
	if p := os.Getenv("INFI9_CONFIG"); p != "" {
		return p
	}
	if runtime.GOOS == "windows" {
		if d, err := os.UserConfigDir(); err == nil {
			return filepath.Join(d, "infi9", "config.yaml")
		}
	}
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "infi9", "config.yaml")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "infi9", "config.yaml")
}

// Load reads the config at path. A missing file yields an empty config.
func Load(path string) (*Config, error) {
	c := &Config{path: path, ClipboardClearAfter: Duration{DefaultClipboardClear}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(data, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.Validate()
}

// Path is where the config was loaded from.
func (c *Config) Path() string { return c.path }

// Validate checks names and auth methods.
func (c *Config) Validate() error {
	seen := map[string]bool{}
	for i, ctx := range c.Contexts {
		if ctx.Name == "" {
			return fmt.Errorf("%s: context #%d has no name", c.path, i+1)
		}
		if seen[ctx.Name] {
			return fmt.Errorf("%s: duplicate context %q", c.path, ctx.Name)
		}
		seen[ctx.Name] = true
		switch ctx.Auth.Method {
		case AuthUniversal, AuthToken, AuthCLI:
		case AuthOIDC:
			if ctx.Auth.JWTFile != "" && ctx.Auth.JWTCommand != "" {
				return fmt.Errorf("%s: context %q: set auth.jwtFile or auth.jwtCommand, not both", c.path, ctx.Name)
			}
		case "":
			return fmt.Errorf("%s: context %q: auth.method is required (%s, %s, %s or %s)", c.path, ctx.Name, AuthUniversal, AuthOIDC, AuthToken, AuthCLI)
		default:
			return fmt.Errorf("%s: context %q: unknown auth.method %q", c.path, ctx.Name, ctx.Auth.Method)
		}
	}
	return nil
}

// Save writes the config with 0600 permissions.
func (c *Config) Save() error {
	if err := c.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return err
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	header := "# infi9 config. Credentials are stored in the OS keyring (infi9 login),\n# never in this file.\n"
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, append([]byte(header), data...), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.path)
}

// Get returns the named context.
func (c *Config) Get(name string) (*Context, bool) {
	for i := range c.Contexts {
		if c.Contexts[i].Name == name {
			return &c.Contexts[i], true
		}
	}
	return nil, false
}

// Current returns the current context, or the only one when unset.
func (c *Config) Current() (*Context, bool) {
	if c.CurrentContext != "" {
		return c.Get(c.CurrentContext)
	}
	if len(c.Contexts) == 1 {
		return &c.Contexts[0], true
	}
	return nil, false
}

// Upsert adds or replaces a context by name.
func (c *Config) Upsert(ctx Context) {
	for i := range c.Contexts {
		if c.Contexts[i].Name == ctx.Name {
			c.Contexts[i] = ctx
			return
		}
	}
	c.Contexts = append(c.Contexts, ctx)
}

// Remove deletes a context by name and reports whether it existed.
func (c *Config) Remove(name string) bool {
	for i := range c.Contexts {
		if c.Contexts[i].Name == name {
			c.Contexts = append(c.Contexts[:i], c.Contexts[i+1:]...)
			if c.CurrentContext == name {
				c.CurrentContext = ""
			}
			return true
		}
	}
	return false
}

// FromEnv builds an implicit context from the variables the Infisical CLI and
// SDKs use, so infi9 works with no config file. ok is false when the
// environment holds no credentials.
func FromEnv() (Context, bool) {
	host := firstEnv("INFISICAL_DOMAIN", "INFISICAL_API_URL", "INFISICAL_HOST")
	host = strings.TrimSuffix(strings.TrimRight(host, "/"), "/api")
	ctx := Context{Name: "env", Host: host, Project: os.Getenv("INFISICAL_PROJECT_ID")}
	switch {
	case os.Getenv("INFISICAL_UNIVERSAL_AUTH_CLIENT_ID") != "" && os.Getenv("INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET") != "":
		ctx.Auth = Auth{Method: AuthUniversal, ClientID: os.Getenv("INFISICAL_UNIVERSAL_AUTH_CLIENT_ID")}
	case os.Getenv("INFISICAL_MACHINE_IDENTITY_ID") != "" && firstEnv(JWTEnvVars...) != "":
		ctx.Auth = Auth{Method: AuthOIDC, IdentityID: os.Getenv("INFISICAL_MACHINE_IDENTITY_ID")}
	case os.Getenv("INFISICAL_TOKEN") != "":
		ctx.Auth = Auth{Method: AuthToken}
	default:
		return Context{}, false
	}
	return ctx, true
}

// JWTEnvVars hold an OIDC JWT, as read by the Infisical CLI
// (INFISICAL_OIDC_AUTH_JWT is its deprecated name).
var JWTEnvVars = []string{"INFISICAL_JWT", "INFISICAL_OIDC_AUTH_JWT"}

func firstEnv(names ...string) string {
	for _, n := range names {
		if v := os.Getenv(n); v != "" {
			return v
		}
	}
	return ""
}
