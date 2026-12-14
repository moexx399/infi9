package creds

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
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
	for _, v := range []string{"INFISICAL_UNIVERSAL_AUTH_CLIENT_ID", "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET", "INFISICAL_TOKEN", "INFISICAL_MACHINE_IDENTITY_ID", "INFISICAL_JWT", "INFISICAL_OIDC_AUTH_JWT"} {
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

func oidcJWT(t *testing.T, a infisical.Authenticator) (*infisical.OIDCAuth, string) {
	t.Helper()
	o, ok := a.(*infisical.OIDCAuth)
	if !ok {
		t.Fatalf("authenticator = %#v", a)
	}
	v, err := o.JWT(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return o, v
}

func TestOIDCFromKeyringAndEnv(t *testing.T) {
	useMem(t)
	ctx := config.Context{Name: "k8s", Auth: config.Auth{Method: config.AuthOIDC, IdentityID: "mi-1", OrganizationSlug: "acme"}}
	if _, err := Authenticator(ctx); err == nil || !strings.Contains(err.Error(), "infi9 login k8s") || !strings.Contains(err.Error(), "INFISICAL_JWT") {
		t.Fatalf("err = %v, want login hint", err)
	}
	_ = Save("k8s", KindJWT, "from-keyring")
	a, err := Authenticator(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if o, v := oidcJWT(t, a); v != "from-keyring" || o.IdentityID != "mi-1" || o.OrgSlug != "acme" || o.Method() != "oidc-auth" {
		t.Fatalf("oidc = %+v, jwt %q", o, v)
	}
	t.Setenv("INFISICAL_OIDC_AUTH_JWT", "from-old-env")
	a, _ = Authenticator(ctx)
	if _, v := oidcJWT(t, a); v != "from-old-env" {
		t.Fatalf("jwt = %q, want deprecated env var over keyring", v)
	}
	t.Setenv("INFISICAL_JWT", "from-env")
	a, _ = Authenticator(ctx)
	if _, v := oidcJWT(t, a); v != "from-env" {
		t.Fatalf("jwt = %q, want INFISICAL_JWT first", v)
	}
}

func TestOIDCIdentityFromEnv(t *testing.T) {
	useMem(t)
	t.Setenv("INFISICAL_JWT", "j")
	ctx := config.Context{Name: "x", Auth: config.Auth{Method: config.AuthOIDC}}
	if _, err := Authenticator(ctx); err == nil || !strings.Contains(err.Error(), "identityId") {
		t.Fatalf("err = %v", err)
	}
	t.Setenv("INFISICAL_MACHINE_IDENTITY_ID", "mi-env")
	a, err := Authenticator(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if o, _ := oidcJWT(t, a); o.IdentityID != "mi-env" {
		t.Fatalf("identity = %q", o.IdentityID)
	}
}

func TestOIDCJWTFileIsReReadAndBeatsEnv(t *testing.T) {
	useMem(t)
	t.Setenv("INFISICAL_JWT", "from-env")
	dir := t.TempDir()
	t.Setenv("TOKDIR", dir)
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := Authenticator(config.Context{Name: "k8s", Auth: config.Auth{Method: config.AuthOIDC, IdentityID: "mi", JWTFile: "$TOKDIR/token"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, v := oidcJWT(t, a); v != "first" {
		t.Fatalf("jwt = %q", v)
	}
	_ = os.WriteFile(path, []byte("rotated"), 0o600)
	if _, v := oidcJWT(t, a); v != "rotated" {
		t.Fatalf("jwt = %q, want the rotated file", v)
	}
	_ = os.Remove(path)
	if _, err := a.(*infisical.OIDCAuth).JWT(context.Background()); err == nil || !strings.Contains(err.Error(), "auth.jwtFile") {
		t.Fatalf("err = %v", err)
	}
}

func TestOIDCJWTCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	useMem(t)
	a, err := Authenticator(config.Context{Name: "gh", Auth: config.Auth{Method: config.AuthOIDC, IdentityID: "mi", JWTCommand: "printf ' a.b.c\\n'"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, v := oidcJWT(t, a); v != "a.b.c" {
		t.Fatalf("jwt = %q", v)
	}
	a, _ = Authenticator(config.Context{Name: "gh", Auth: config.Auth{Method: config.AuthOIDC, IdentityID: "mi", JWTCommand: "echo leaked.stdout.token; echo 'gcloud: not logged in' >&2; exit 3"}})
	_, err = a.(*infisical.OIDCAuth).JWT(context.Background())
	if err == nil || !strings.Contains(err.Error(), "not logged in") || strings.Contains(err.Error(), "leaked") {
		t.Fatalf("err = %v", err)
	}
}

func TestNeedsStoredSecret(t *testing.T) {
	for _, tc := range []struct {
		a    config.Auth
		want bool
	}{
		{config.Auth{Method: config.AuthUniversal}, true},
		{config.Auth{Method: config.AuthToken}, true},
		{config.Auth{Method: config.AuthCLI}, false},
		{config.Auth{Method: config.AuthOIDC}, true},
		{config.Auth{Method: config.AuthOIDC, JWTFile: "/t"}, false},
		{config.Auth{Method: config.AuthOIDC, JWTCommand: "x"}, false},
	} {
		if got := NeedsStoredSecret(tc.a); got != tc.want {
			t.Errorf("%+v: %v", tc.a, got)
		}
	}
}
