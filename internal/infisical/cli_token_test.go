package infisical

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSameInstance(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"https://app.infisical.com", "https://app.infisical.com/api", true},
		{"https://App.Infisical.com/", "https://app.infisical.com", true},
		{"https://infisical.corp.example:443", "https://infisical.corp.example/api", true},
		{"http://localhost:80/", "http://localhost/api", true},
		{"https://infisical.corp.example/infisical", "https://infisical.corp.example/infisical/api", true},
		{"https://eu.infisical.com", "https://app.infisical.com/api", false},
		{"http://infisical.corp.example", "https://infisical.corp.example", false},
		{"https://infisical.corp.example:8443", "https://infisical.corp.example", false},
		{"", "https://app.infisical.com", false},
	} {
		if got := sameInstance(tc.a, tc.b); got != tc.want {
			t.Errorf("sameInstance(%q, %q) = %v", tc.a, tc.b, got)
		}
	}
}

const cliConfigJSON = `{
  "loggedInUserEmail": "brandon@example.com",
  "LoggedInUserDomain": "https://eu.infisical.com",
  "vaultBackendType": "file",
  "vaultBackendPassphrase": "cGFzcw==",
  "activeProfile": "default",
  "profiles": [
    {"name": "default", "email": "brandon@example.com", "domain": "https://eu.infisical.com"},
    {"name": "corp", "email": "brandon@corp.example", "domain": "https://infisical.corp.example:443"}
  ]
}`

func TestCLIConfigPick(t *testing.T) {
	t.Setenv("INFISICAL_PROFILE", "")
	var c cliConfig
	dir := t.TempDir()
	path := filepath.Join(dir, "c.json")
	_ = os.WriteFile(path, []byte(cliConfigJSON), 0o600)
	c, err := (&CLIToken{ConfigFile: path}).readCLIConfig()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		profile, domain         string
		wantProfile, wantDomain string
	}{
		// The default profile matches: leave the choice to the CLI.
		{"", "https://eu.infisical.com/api", "", "https://eu.infisical.com/api"},
		// Another profile is the only login for this host: use it, spelled its way.
		{"", "https://infisical.corp.example/api", "corp", "https://infisical.corp.example:443/api"},
		// No login for the host: pass it through so the CLI refuses.
		{"", "https://app.infisical.com/api", "", "https://app.infisical.com/api"},
		// An explicit profile wins.
		{"default", "https://infisical.corp.example/api", "default", "https://infisical.corp.example/api"},
	} {
		p, d := c.pick(tc.profile, tc.domain)
		if p != tc.wantProfile || d != tc.wantDomain {
			t.Errorf("pick(%q, %q) = %q, %q; want %q, %q", tc.profile, tc.domain, p, d, tc.wantProfile, tc.wantDomain)
		}
	}
	t.Setenv("INFISICAL_PROFILE", "default")
	if p, _ := c.pick("", "https://infisical.corp.example/api"); p != "" {
		t.Errorf("INFISICAL_PROFILE set, picked %q", p)
	}
}

// fakeCLI writes an `infisical` stand-in that logs its arguments and prints
// a token only for the corp domain and profile, like CLI v0.45.21.
func fakeCLI(t *testing.T) (bin, argsLog string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	dir := t.TempDir()
	argsLog = filepath.Join(dir, "args")
	bin = filepath.Join(dir, "infisical")
	script := `#!/bin/sh
echo "$@" > "` + argsLog + `"
case "$*" in
  *"--domain https://infisical.corp.example:443/api --profile corp"*) echo "h.eyJleHAiOjk5OTk5OTk5OTl9.s"; exit 0 ;;
esac
echo "error: invalid token format" >&2
echo "[infisical user get token]: Invalid token format" >&2
exit 1
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, argsLog
}

func TestCLITokenPicksTheProfileForTheHost(t *testing.T) {
	t.Setenv("INFISICAL_PROFILE", "")
	bin, argsLog := fakeCLI(t)
	cfg := filepath.Join(t.TempDir(), "c.json")
	_ = os.WriteFile(cfg, []byte(cliConfigJSON), 0o600)
	tok, err := (&CLIToken{Command: bin, Domain: "https://infisical.corp.example/api", ConfigFile: cfg}).Token(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if tok != "h.eyJleHAiOjk5OTk5OTk5OTl9.s" {
		t.Fatalf("token = %q", tok)
	}
	if b, _ := os.ReadFile(argsLog); !strings.Contains(string(b), "--profile corp") {
		t.Fatalf("args = %s", b)
	}
}

func TestCLITokenExplainsADomainMismatch(t *testing.T) {
	t.Setenv("INFISICAL_PROFILE", "")
	bin, _ := fakeCLI(t)
	cfg := filepath.Join(t.TempDir(), "c.json")
	_ = os.WriteFile(cfg, []byte(cliConfigJSON), 0o600)
	_, err := (&CLIToken{Command: bin, Domain: "https://app.infisical.com/api", ConfigFile: cfg}).Token(context.Background(), nil)
	if err == nil {
		t.Fatal("no error")
	}
	msg := err.Error()
	for _, want := range []string{"invalid token format", "no login for https://app.infisical.com", `"default" (https://eu.infisical.com)`, "infisical login --domain https://app.infisical.com --profile"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "cGFzcw") {
		t.Error("error leaks the vault passphrase")
	}

	_, err = (&CLIToken{Command: bin, Domain: "https://infisical.corp.example/api", Profile: "default", ConfigFile: cfg}).Token(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), `CLI profile "default" is not logged in to https://infisical.corp.example; profiles that are: corp`) {
		t.Fatalf("err = %v", err)
	}

	_, err = (&CLIToken{Command: bin, Domain: "https://app.infisical.com/api", ConfigFile: filepath.Join(t.TempDir(), "missing.json")}).Token(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "not logged in. Run: infisical login --domain https://app.infisical.com") {
		t.Fatalf("err = %v", err)
	}
}
