package creds

import (
	"errors"
	"strings"
	"testing"

	"github.com/moexx399/infi9/internal/config"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/zalando/go-keyring"
)

type memKeyring map[string]string

func (m memKeyring) Get(s, u string) (string, error) {
	v, ok := m[s+"/"+u]
	if !ok {
		return "", keyring.ErrNotFound
	}
	return v, nil
}
func (m memKeyring) Set(s, u, p string) error { m[s+"/"+u] = p; return nil }
func (m memKeyring) Delete(s, u string) error {
	if _, ok := m[s+"/"+u]; !ok {
		return keyring.ErrNotFound
	}
	delete(m, s+"/"+u)
	return nil
}

func useMem(t *testing.T) memKeyring {
	m := memKeyring{}
	old := Store
	Store = m
	t.Cleanup(func() { Store = old })
	for _, v := range []string{"INFISICAL_UNIVERSAL_AUTH_CLIENT_ID", "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET", "INFISICAL_TOKEN"} {
		t.Setenv(v, "")
	}
	return m
}

func TestUniversalAuthFromKeyring(t *testing.T) {
	useMem(t)
	ctx := config.Context{Name: "prod", Host: "eu", Auth: config.Auth{Method: config.AuthUniversal, ClientID: "cid", OrganizationSlug: "acme"}}
	if _, err := Authenticator(ctx); err == nil || !strings.Contains(err.Error(), "infi9 login prod") {
		t.Fatalf("err = %v, want login hint", err)
	}
	if err := Save("prod", KindClientSecret, "s3cret"); err != nil {
		t.Fatal(err)
	}
	a, err := Authenticator(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ua, ok := a.(*infisical.UniversalAuth)
	if !ok || ua.ClientID != "cid" || ua.ClientSecret != "s3cret" || ua.OrgSlug != "acme" {
		t.Fatalf("authenticator = %#v", a)
	}
}

func TestEnvOverridesKeyring(t *testing.T) {
	useMem(t)
	_ = Save("dev", KindToken, "from-keyring")
	t.Setenv("INFISICAL_TOKEN", "from-env")
	a, err := Authenticator(config.Context{Name: "dev", Auth: config.Auth{Method: config.AuthToken}})
	if err != nil {
		t.Fatal(err)
	}
	if st := a.(infisical.StaticToken); st.Value != "from-env" {
		t.Fatalf("token = %q", st.Value)
	}
}

func TestDeleteMissingIsOK(t *testing.T) {
	useMem(t)
	if err := Delete("x", KindToken); err != nil {
		t.Fatal(err)
	}
}

func TestCLIAuthUsesContextDomain(t *testing.T) {
	useMem(t)
	a, err := Authenticator(config.Context{Name: "sh", Host: "infisical.corp.example", Auth: config.Auth{Method: config.AuthCLI, CLIPath: "/opt/infisical"}})
	if err != nil {
		t.Fatal(err)
	}
	c := a.(*infisical.CLIToken)
	if c.Domain != "https://infisical.corp.example/api" || c.Command != "/opt/infisical" {
		t.Fatalf("cli = %+v", c)
	}
}

func TestKeyringErrorsMentionEnvVar(t *testing.T) {
	old := Store
	Store = failing{}
	t.Cleanup(func() { Store = old })
	t.Setenv("INFISICAL_TOKEN", "")
	_, err := Authenticator(config.Context{Name: "x", Auth: config.Auth{Method: config.AuthToken}})
	if err == nil || !strings.Contains(err.Error(), "INFISICAL_TOKEN") {
		t.Fatalf("err = %v", err)
	}
}

type failing struct{}

func (failing) Get(string, string) (string, error) { return "", errors.New("dbus: no session bus") }
func (failing) Set(string, string, string) error   { return errors.New("dbus: no session bus") }
func (failing) Delete(string, string) error        { return errors.New("dbus: no session bus") }
