package ui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/clipboard"
	"github.com/moexx399/infi9/internal/config"
	"github.com/moexx399/infi9/internal/infisical"
)

func TestDrillDownProjectsEnvsSecrets(t *testing.T) {
	h := start(t, infisical.NewDemo(), nil)
	h.waitFor("Projects")
	h.waitFor("api-gateway")
	h.waitFor("data-pipeline")
	h.snapshot("projects")

	h.key(tcell.KeyEnter) // first row: api-gateway
	h.waitFor("Environments(api-gateway)")
	h.waitFor("Development")

	h.key(tcell.KeyEnter) // dev
	h.waitFor("Secrets(dev:/)")
	h.waitFor("DATABASE_URL")
	h.waitFor("backend/")
	h.snapshot("secrets")
	if strings.Contains(h.text(), "postgres://") {
		t.Fatal("secret value rendered without being revealed")
	}
	if n := h.api.CallCount("GetSecret"); n != 0 {
		t.Fatalf("GetSecret called %d times before any reveal", n)
	}
	if !strings.Contains(h.text(), "<projects>") || !strings.Contains(h.text(), "<dev:/>") {
		t.Fatalf("crumbs missing:\n%s", h.text())
	}

	// Esc walks back up.
	h.key(tcell.KeyEscape)
	h.waitFor("Environments(api-gateway)")
	h.key(tcell.KeyEscape)
	h.waitFor("Projects")
}

func openDevSecrets(t *testing.T, h *harness) {
	t.Helper()
	h.typ(":")
	h.typ("proj api-gateway")
	h.key(tcell.KeyEnter)
	h.waitFor("Environments(api-gateway)")
	h.typ(":")
	h.typ("sec dev:/")
	h.key(tcell.KeyEnter)
	h.waitFor("DATABASE_URL")
}

func TestRevealAndHide(t *testing.T) {
	h := start(t, infisical.NewDemo(), nil)
	h.waitFor("api-gateway")
	openDevSecrets(t, h)

	h.typ("/")
	h.typ("^DATABASE")
	h.key(tcell.KeyEnter)
	h.waitFor("</^DATABASE>")
	h.waitGone("REDIS_URL")

	h.typ("x")
	h.waitFor("postgres://app:devpass@localhost:5432/app")
	h.snapshot("revealed")
	if n := h.api.CallCount("GetSecret"); n != 1 {
		t.Fatalf("GetSecret calls = %d, want 1", n)
	}
	h.typ("x")
	h.waitGone("postgres://")

	// Esc clears the filter before it navigates back.
	h.key(tcell.KeyEscape)
	h.waitFor("REDIS_URL")
	h.waitFor("Secrets(dev:/)")
}

func TestFolderNavigationAndEnvSwitch(t *testing.T) {
	h := start(t, infisical.NewDemo(), nil)
	h.waitFor("api-gateway")
	openDevSecrets(t, h)

	h.key(tcell.KeyEnter) // cursor starts on the first row, folder backend/
	h.waitFor("Secrets(dev:/backend)")
	h.waitFor("SMTP_PASSWORD")
	h.waitFor("oauth/")

	h.typ("3") // prod, same path
	h.waitFor("Secrets(prod:/backend)")

	h.typ("-")
	h.waitFor("Secrets(prod:/)")
	h.waitFor("STRIPE_SECRET_KEY")
	if strings.Contains(h.text(), "FEATURE_FLAGS") {
		t.Fatal("prod has no FEATURE_FLAGS in the demo data")
	}
}

func TestStartupTarget(t *testing.T) {
	h := start(t, infisical.NewDemo(), func(o *Options) {
		o.Project, o.Env, o.Path = "billing", "staging", "/workers"
	})
	h.waitFor("Secrets(staging:/workers)")
	h.waitFor("QUEUE_URL")
	h.waitFor("billing / staging") // header
	h.key(tcell.KeyEscape)
	h.waitFor("Environments(billing)")
}

func TestCompareAcrossEnvs(t *testing.T) {
	h := start(t, infisical.NewDemo(), nil)
	h.waitFor("api-gateway")
	openDevSecrets(t, h)
	h.typ("/")
	h.typ("FEATURE")
	h.key(tcell.KeyEnter)
	h.waitGone("REDIS_URL")
	h.key(tcell.KeyCtrlE)
	h.waitFor("Compare(/FEATURE_FLAGS)")
	h.waitFor("missing") // prod lacks it
	h.waitFor("value B") // staging differs from dev
	if strings.Contains(h.text(), "beta-checkout") {
		t.Fatal("compare rendered values before reveal")
	}
	h.typ("x")
	h.waitFor("beta-checkout,new-nav")
	h.snapshot("compare")
}

func TestDescribeAndCopy(t *testing.T) {
	fake := infisical.NewDemo()
	h := start(t, fake, nil)
	copied := make(chan string, 1)
	h.app.tv.QueueUpdateDraw(func() {
		h.app.clip = clipboard.NewOSC52Only(func(b []byte) { copied <- string(b) })
	})
	h.sync()
	h.waitFor("api-gateway")
	openDevSecrets(t, h)
	h.typ("/")
	h.typ("JWT")
	h.key(tcell.KeyEnter)
	h.waitGone("REDIS_URL")

	h.typ("c")
	h.waitFor("Copied JWT_SIGNING_KEY")
	if got := <-copied; got != "dev-signing-key" {
		t.Fatalf("copied %q", got)
	}
	if strings.Contains(h.text(), "dev-signing-key") {
		t.Fatal("copy must not reveal the value")
	}

	h.typ("d")
	h.waitFor("Describe(dev:/JWT_SIGNING_KEY)")
	h.waitFor("HS256 key for session tokens")
	h.waitFor("x to reveal")
	h.snapshot("describe")
	h.typ("x")
	h.waitFor("dev-signing-key")
}

func TestHelpAndUnknownCommand(t *testing.T) {
	h := start(t, infisical.NewDemo(), nil)
	h.waitFor("api-gateway")
	h.typ("?")
	h.waitFor("SECRETS VIEW")
	h.key(tcell.KeyEscape)
	h.waitFor("Projects")
	h.typ(":")
	h.typ("bogus")
	h.key(tcell.KeyEnter)
	h.waitFor(`unknown command "bogus"`)
}

func TestConnectFailureShowsContexts(t *testing.T) {
	h := start(t, infisical.NewDemo(), func(o *Options) {
		o.Connect = func(_ context.Context, c config.Context) (infisical.API, error) {
			return nil, errors.New("universal auth login: 401 invalid credentials")
		}
	})
	h.waitFor("Contexts")
	h.waitFor("invalid credentials")
	h.waitFor("other")
}

func TestSwitchContext(t *testing.T) {
	a, b := infisical.NewDemo(), infisical.NewDemo()
	b.Projects = b.Projects[:1]
	b.Projects[0].Name = "only-in-other"
	h := start(t, a, func(o *Options) {
		o.Connect = func(_ context.Context, c config.Context) (infisical.API, error) {
			if c.Name == "other" {
				return b, nil
			}
			return a, nil
		}
	})
	h.waitFor("api-gateway")
	h.typ(":")
	h.typ("ctx other")
	h.key(tcell.KeyEnter)
	h.waitFor("only-in-other")
	h.waitGone("data-pipeline")
}

func TestExportWritesPrivateFile(t *testing.T) {
	h := start(t, infisical.NewDemo(), nil)
	h.waitFor("api-gateway")
	openDevSecrets(t, h)
	h.typ("/")
	h.typ("URL")
	h.key(tcell.KeyEnter)
	h.waitGone("JWT_SIGNING_KEY")

	out := filepath.Join(t.TempDir(), "dev.env")
	h.typ("E")
	h.waitFor("Export 2 secrets")
	// Replace the suggested name.
	h.key(tcell.KeyCtrlU)
	h.typ(out)
	h.key(tcell.KeyEnter)
	h.waitFor("Exported 2 secrets")

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	want := "DATABASE_URL=postgres://app:devpass@localhost:5432/app\nREDIS_URL=redis://localhost:6379/0\n"
	if string(data) != want {
		t.Fatalf("export =\n%s\nwant\n%s", data, want)
	}
	if fi, _ := os.Stat(out); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", fi.Mode().Perm())
	}

	// Never overwrite.
	h.typ("E")
	h.waitFor("Export 2 secrets")
	h.key(tcell.KeyCtrlU)
	h.typ(out)
	h.key(tcell.KeyEnter)
	h.waitFor("already exists")
}

func TestImportsView(t *testing.T) {
	h := start(t, infisical.NewDemo(), func(o *Options) {
		o.Project, o.Env, o.Path = "api-gateway", "staging", "/backend"
	})
	h.waitFor("SMTP_PASSWORD")
	h.typ("i")
	h.waitFor("Imports(staging:/backend)")
	h.waitFor("import")
	h.key(tcell.KeyEnter)
	h.waitFor("Secrets(staging:/)")
}

func TestExactCommandIsNotReplacedByCompletion(t *testing.T) {
	h := start(t, infisical.NewDemo(), nil)
	h.waitFor("api-gateway")
	h.typ(":")
	h.typ("pam") // "pamfolders" is a longer command with the same prefix
	h.key(tcell.KeyEnter)
	h.waitFor("Accounts(all folders)")
}
