// Package creds stores context credentials in the OS keyring and turns a
// context into an infisical.Authenticator.
package creds

import (
	"errors"
	"fmt"
	"os"

	"github.com/moexx399/infi9/internal/config"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/zalando/go-keyring"
)

// Service is the keyring service name.
const Service = "infi9"

// Kinds of stored credential.
const (
	KindClientSecret = "client-secret"
	KindToken        = "token"
)

// Keyring abstracts the OS keyring so tests can swap it.
type Keyring interface {
	Get(service, user string) (string, error)
	Set(service, user, password string) error
	Delete(service, user string) error
}

type osKeyring struct{}

func (osKeyring) Get(s, u string) (string, error) { return keyring.Get(s, u) }
func (osKeyring) Set(s, u, p string) error        { return keyring.Set(s, u, p) }
func (osKeyring) Delete(s, u string) error        { return keyring.Delete(s, u) }

// Store is the keyring in use. Tests may replace it.
var Store Keyring = osKeyring{}

func account(ctxName, kind string) string { return ctxName + ":" + kind }

// KindFor returns the credential kind a context's auth method needs, or ""
// when it needs none (infisical-cli).
func KindFor(method string) string {
	switch method {
	case config.AuthUniversal:
		return KindClientSecret
	case config.AuthToken:
		return KindToken
	}
	return ""
}

// Save stores a credential for a context.
func Save(ctxName, kind, value string) error {
	if err := Store.Set(Service, account(ctxName, kind), value); err != nil {
		return fmt.Errorf("save to OS keyring: %w (use environment variables instead if no keyring is available)", err)
	}
	return nil
}

// Delete removes a stored credential. A missing entry is not an error.
func Delete(ctxName, kind string) error {
	err := Store.Delete(Service, account(ctxName, kind))
	if errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return err
}

// lookup returns the credential from the environment first, then the keyring.
func lookup(ctxName, kind, envName string) (string, error) {
	if v := os.Getenv(envName); v != "" {
		return v, nil
	}
	v, err := Store.Get(Service, account(ctxName, kind))
	if errors.Is(err, keyring.ErrNotFound) {
		return "", fmt.Errorf("no %s for context %q: run `infi9 login %s` or set %s", kind, ctxName, ctxName, envName)
	}
	if err != nil {
		return "", fmt.Errorf("read %s for context %q from OS keyring: %w (or set %s)", kind, ctxName, err, envName)
	}
	return v, nil
}

// Authenticator builds the authenticator for a context.
func Authenticator(c config.Context) (infisical.Authenticator, error) {
	switch c.Auth.Method {
	case config.AuthUniversal:
		id := c.Auth.ClientID
		if v := os.Getenv("INFISICAL_UNIVERSAL_AUTH_CLIENT_ID"); v != "" && id == "" {
			id = v
		}
		if id == "" {
			return nil, fmt.Errorf("context %q: auth.clientId is not set", c.Name)
		}
		secret, err := lookup(c.Name, KindClientSecret, "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET")
		if err != nil {
			return nil, err
		}
		return &infisical.UniversalAuth{ClientID: id, ClientSecret: secret, OrgSlug: c.Auth.OrganizationSlug}, nil
	case config.AuthToken:
		tok, err := lookup(c.Name, KindToken, "INFISICAL_TOKEN")
		if err != nil {
			return nil, err
		}
		return infisical.StaticToken{Value: tok}, nil
	case config.AuthCLI:
		host, err := infisical.NormalizeHost(c.Host)
		if err != nil {
			return nil, err
		}
		return &infisical.CLIToken{Command: c.Auth.CLIPath, Domain: host + "/api"}, nil
	}
	return nil, fmt.Errorf("context %q: unknown auth method %q", c.Name, c.Auth.Method)
}
