package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadMissingFileIsEmpty(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "nope.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Contexts) != 0 || c.ClipboardClearAfter.Duration != DefaultClipboardClear {
		t.Fatalf("config = %+v", c)
	}
}

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "config.yaml")
	c, _ := Load(path)
	c.RefreshInterval = Duration{30 * time.Second}
	c.Upsert(Context{Name: "prod", Host: "https://infisical.example.com", Auth: Auth{Method: AuthUniversal, ClientID: "cid"}, Danger: true, TLS: TLS{CAFile: "/etc/ca.pem"}})
	c.Upsert(Context{Name: "cloud", Host: "https://app.infisical.com", Auth: Auth{Method: AuthCLI}})
	c.CurrentContext = "prod"
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", fi.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cur, ok := got.Current()
	if !ok || cur.Name != "prod" || !cur.Danger || cur.TLS.CAFile != "/etc/ca.pem" || cur.Auth.ClientID != "cid" {
		t.Fatalf("current = %+v", cur)
	}
	if got.RefreshInterval.Duration != 30*time.Second {
		t.Fatalf("refresh = %v", got.RefreshInterval)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "tls") && strings.Count(string(raw), "tls:") != 1 {
		t.Fatalf("empty TLS block written:\n%s", raw)
	}
	if !got.Remove("prod") || got.CurrentContext != "" {
		t.Fatal("Remove did not clear current context")
	}
}

func TestValidate(t *testing.T) {
	for name, yml := range map[string]string{
		"no method":    "contexts:\n  - name: a\n    host: us\n",
		"bad method":   "contexts:\n  - name: a\n    auth: {method: password}\n",
		"duplicate":    "contexts:\n  - name: a\n    auth: {method: token}\n  - name: a\n    auth: {method: token}\n",
		"no name":      "contexts:\n  - host: us\n    auth: {method: token}\n",
		"bad duration": "refreshInterval: soon\ncontexts: []\n",
	} {
		path := filepath.Join(t.TempDir(), "c.yaml")
		_ = os.WriteFile(path, []byte(yml), 0o600)
		if _, err := Load(path); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestFromEnv(t *testing.T) {
	t.Setenv("INFISICAL_UNIVERSAL_AUTH_CLIENT_ID", "")
	t.Setenv("INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET", "")
	t.Setenv("INFISICAL_TOKEN", "")
	t.Setenv("INFISICAL_MACHINE_IDENTITY_ID", "")
	t.Setenv("INFISICAL_JWT", "")
	t.Setenv("INFISICAL_OIDC_AUTH_JWT", "")
	if _, ok := FromEnv(); ok {
		t.Fatal("context from empty env")
	}
	t.Setenv("INFISICAL_DOMAIN", "https://infisical.example.com/api")
	t.Setenv("INFISICAL_UNIVERSAL_AUTH_CLIENT_ID", "id")
	t.Setenv("INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET", "s")
	c, ok := FromEnv()
	if !ok || c.Auth.Method != AuthUniversal || c.Host != "https://infisical.example.com" || c.Auth.ClientID != "id" {
		t.Fatalf("FromEnv = %+v, %v", c, ok)
	}
}

func TestFromEnvOIDC(t *testing.T) {
	t.Setenv("INFISICAL_UNIVERSAL_AUTH_CLIENT_ID", "")
	t.Setenv("INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET", "")
	t.Setenv("INFISICAL_TOKEN", "")
	t.Setenv("INFISICAL_JWT", "")
	t.Setenv("INFISICAL_MACHINE_IDENTITY_ID", "mi-1")
	if _, ok := FromEnv(); ok {
		t.Fatal("context from an identity ID without a JWT")
	}
	t.Setenv("INFISICAL_OIDC_AUTH_JWT", "a.b.c")
	c, ok := FromEnv()
	if !ok || c.Auth.Method != AuthOIDC || c.Auth.IdentityID != "mi-1" {
		t.Fatalf("FromEnv = %+v, %v", c, ok)
	}
}

func TestValidateOIDCSources(t *testing.T) {
	c := &Config{path: "x.yaml", Contexts: []Context{{Name: "k", Auth: Auth{Method: AuthOIDC, IdentityID: "mi", JWTFile: "/t", JWTCommand: "cat /t"}}}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("err = %v", err)
	}
	c.Contexts[0].Auth.JWTCommand = ""
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}
