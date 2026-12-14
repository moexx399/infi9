package ui

import (
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
)

func cmd(h *harness, line string) {
	h.typ(":")
	h.typ(line)
	h.key(tcell.KeyEnter)
}

func TestFindAcrossProjects(t *testing.T) {
	fake := infisical.NewDemo()
	h := start(t, fake, nil)
	h.waitFor("api-gateway")
	cmd(h, "find ^S3_SECRET")
	h.waitFor("Find(^S3_SECRET)")
	h.waitFor("match(es) in")
	txt := h.text()
	// 4 secret projects: 3 with dev/staging/prod, web-frontend with 2 envs.
	if n := strings.Count(txt, "S3_SECRET_ACCESS_KEY"); n != 11 {
		t.Fatalf("found %d rows, want 11:\n%s", n, txt)
	}
	if fake.CallCount("ListSecretValues")+fake.CallCount("GetSecret") != 0 {
		t.Fatal("find must not read values")
	}
	h.snapshot("find")
	h.key(tcell.KeyEnter)
	h.waitFor("Secrets(dev:/backend)")
	h.key(tcell.KeyEscape)
	h.waitFor("Find(^S3_SECRET)")
}

func TestEnvDiff(t *testing.T) {
	fake := infisical.NewDemo()
	h := start(t, fake, func(o *Options) { o.Project, o.Env = "api-gateway", "dev" })
	h.waitFor("DATABASE_URL")
	h.typ("D")
	h.waitFor("Diff(api-gateway:/)")
	h.waitFor("missing: prod")
	if fake.CallCount("ListSecretValues") != 0 {
		t.Fatal("values fetched before v")
	}
	h.typ("v")
	h.waitFor("have different values")
	h.waitFor("values differ")
	h.snapshot("diff")
	txt := h.text()
	// SENTRY_DSN is identical everywhere.
	for _, l := range strings.Split(txt, "\n") {
		if strings.Contains(l, "SENTRY_DSN") && !strings.Contains(l, "same") {
			t.Fatalf("SENTRY_DSN should be same: %q", l)
		}
		if strings.Contains(l, "postgres://") {
			t.Fatal("value rendered in diff")
		}
	}
	h.typ("m")
	h.waitGone("SENTRY_DSN")
}

func TestSyncsRotationsPulse(t *testing.T) {
	fake := infisical.NewDemo()
	fake.Who.Kind = "user"
	h := start(t, fake, nil)
	h.waitFor("api-gateway")
	cmd(h, "syncs")
	h.waitFor("Syncs(all projects)")
	h.waitFor("aws-ssm-prod")
	h.waitFor("f5-edge")
	h.waitFor("5 sync(s), 2 failed")
	h.snapshot("syncs")
	txt := h.text()
	if strings.Index(txt, "aws-ssm-prod") > strings.Index(txt, "gh-actions-prod") {
		t.Fatal("failed syncs should sort first")
	}
	h.key(tcell.KeyEnter)
	h.waitFor("Message:")
	h.key(tcell.KeyEscape)

	cmd(h, "rot")
	h.waitFor("Rotations(all projects)")
	h.waitFor("stripe-restricted-key")
	h.waitFor("permission denied")

	cmd(h, "pulse")
	h.waitFor("Pulse(demo)")
	h.waitFor("2 failed of 5")
	h.waitFor("1 failed of 2")
	h.waitFor("2 unresolved (2 high)")
	h.waitFor("2 approval(s) waiting for you")
	h.snapshot("pulse")
}

func TestExpiry(t *testing.T) {
	h := start(t, infisical.NewDemo(), nil)
	h.waitFor("api-gateway")
	cmd(h, "expiry")
	h.waitFor("Expiring(next 30d)")
	h.waitFor("legacy.acme.dev") // expired 35d ago still shows
	h.waitFor("api.acme.dev")
	h.waitFor("ci-deployer a1b2…") // client secret expires in 8d
	h.waitFor("pam grant")
	if strings.Contains(h.text(), "payments-svc") {
		t.Fatal("payments-svc expires in 325d, outside the window")
	}
	h.snapshot("expiry")
	h.typ("w") // 90d
	h.typ("w") // 365d
	h.waitFor("payments-svc")
	h.waitFor("legacy-jenkins dead…")
}

func TestDynamicAndLeases(t *testing.T) {
	h := start(t, infisical.NewDemo(), func(o *Options) { o.Project, o.Env = "api-gateway", "prod" })
	h.waitFor("DATABASE_URL")
	h.typ("y")
	h.waitFor("Dynamic(prod:/)")
	h.waitFor("revocation failing")
	h.typ("/")
	h.typ("orders")
	h.key(tcell.KeyEnter)
	h.key(tcell.KeyEnter)
	h.waitFor("Leases(orders-db-readonly)")
	h.waitFor("v-infisical-ro-7f3a")
}

func TestAuditView(t *testing.T) {
	h := start(t, infisical.NewDemo(), nil)
	h.waitFor("api-gateway")
	cmd(h, "audit")
	h.waitFor("Audit(organization, last 7d)")
	h.waitFor("/STRIPE_SECRET_KEY")
	h.waitFor("login-identity-universal-auth")
	h.snapshot("audit")
	h.typ("/")
	h.typ("delete")
	h.key(tcell.KeyEnter)
	h.key(tcell.KeyEnter)
	h.waitFor("Event(delete-secret)")
	h.waitFor(`"secretKey": "OLD_FLAG"`)
	h.key(tcell.KeyEscape)
	h.key(tcell.KeyEscape)
	// Scope to a project.
	h.key(tcell.KeyEscape)
	cmd(h, "proj billing")
	h.waitFor("Environments(billing)")
	cmd(h, "audit")
	h.waitFor("Audit(billing, last 7d)")
	h.waitFor("QUEUE_URL")
	h.waitGone("STRIPE_SECRET_KEY")
}

func TestAccessViews(t *testing.T) {
	h := start(t, infisical.NewDemo(), nil)
	h.waitFor("api-gateway")
	h.typ("m")
	h.waitFor("Access(api-gateway)")
	h.waitFor("dana@acme.dev")
	h.waitFor("member,prod-readonly*")
	h.waitFor("SRE")
	h.snapshot("access")
	h.typ("r")
	h.waitFor("Roles(api-gateway)")
	h.waitFor("prod-readonly")
	h.key(tcell.KeyEscape)
	h.typ("/")
	h.typ("ci-deployer")
	h.key(tcell.KeyEnter)
	h.key(tcell.KeyEnter)
	h.waitFor("ClientSecrets(ci-deployer)")
	h.waitFor("GitHub Actions")
	h.waitFor("revoked")

	cmd(h, "identities")
	h.waitFor("Identities(organization)")
	h.waitFor("k8s-operator")
	h.waitFor("kubernetes-auth")
}

func TestKMSAndScanningProjects(t *testing.T) {
	h := start(t, infisical.NewDemo(), nil)
	h.waitFor("platform-kms")
	h.waitFor("scanning")
	cmd(h, "keys")
	h.waitFor("Keys(platform-kms)")
	h.waitFor("delete-protected")
	h.waitFor("disabled")
	cmd(h, "findings")
	h.waitFor("Findings(Secret Scanning)")
	h.waitFor("terraform/prod.tfvars:12")
	h.snapshot("findings")
	h.key(tcell.KeyEnter)
	h.waitFor("Finding(aws-access-token)")
	h.waitFor("leaked secret itself is not shown")
	h.key(tcell.KeyEscape)
	h.typ("D")
	h.waitFor("DataSources(Secret Scanning)")
	h.waitFor("disconnected")
}

func TestPamApprovals(t *testing.T) {
	fake := infisical.NewDemo()
	h := start(t, fake, func(o *Options) { o.Project = "Privileged Access" })
	h.waitFor("orders-db-admin")
	h.typ("A")
	h.waitFor("Approvals(waiting for you)")
	h.waitFor("INC-2240")
	h.snapshot("approvals")
	h.typ("/")
	h.typ("Sam")
	h.key(tcell.KeyEnter)
	h.waitGone("rotate kubeconfig")
	h.typ("a")
	h.waitFor("Approve Sam Ortiz → orders-db-admin?")
	h.typ("looks fine")
	h.key(tcell.KeyEnter)
	h.waitFor("approved Sam Ortiz's request")
	h.waitGone("INC-2240")
	if d := fake.Decisions(); len(d) != 1 || d[0] != `ar-1 approved "looks fine"` {
		t.Fatalf("decisions = %v", d)
	}
	// esc on the prompt sends nothing.
	h.key(tcell.KeyEscape) // clear the filter
	h.waitFor("rotate kubeconfig")
	h.typ("r")
	h.waitFor("Reject Dana Kim")
	h.key(tcell.KeyEscape)
	h.waitFor("rotate kubeconfig")
	if len(fake.Decisions()) != 1 {
		t.Fatal("cancelled reject was sent")
	}
}

func TestPamApprovalsReadOnly(t *testing.T) {
	fake := infisical.NewDemo()
	h := start(t, fake, func(o *Options) { o.Project, o.ReadOnly = "Privileged Access", true })
	h.waitFor("read-only")
	h.waitFor("orders-db-admin")
	h.typ("A")
	h.waitFor("INC-2240")
	h.typ("a")
	h.waitFor("approvals are disabled")
	if fake.CallCount("DecidePamAccessRequest") != 0 {
		t.Fatal("decision sent in read-only mode")
	}
}

func TestPamApprovalsMachineIdentity(t *testing.T) {
	fake := infisical.NewDemo()
	fake.Ops.ApprovalsUser = false
	h := start(t, fake, func(o *Options) { o.Project = "Privileged Access" })
	h.waitFor("orders-db-admin")
	h.typ("A")
	h.waitFor("approvals need a user login")
}

func TestHotkeysAndPlugins(t *testing.T) {
	ran := make(chan []string, 2)
	h := start(t, infisical.NewDemo(), func(o *Options) {
		o.Project, o.Env = "api-gateway", "dev"
		o.Hotkeys = []Hotkey{{Key: "shift-p", Command: "pulse"}}
		o.Plugins = []Plugin{{Name: "Open in editor", Key: "ctrl-o", Scopes: []string{"secrets"}, Command: "echo",
			Args: []string{"$INFI9_PROJECT_SLUG", "$INFI9_ENV:$INFI9_PATH", "$INFI9_KEY"}}}
		o.Exec = func(name string, args []string) error { ran <- append([]string{name}, args...); return nil }
	})
	h.waitFor("DATABASE_URL")
	h.waitFor("<ctrl-o> Open in editor") // shown in the header menu
	h.typ("/")
	h.typ("^JWT")
	h.key(tcell.KeyEnter)
	h.waitGone("REDIS_URL")
	h.key(tcell.KeyCtrlO)
	h.waitFor("Open in editor finished")
	got := <-ran
	if strings.Join(got, " ") != "echo api-gateway dev:/ JWT_SIGNING_KEY" {
		t.Fatalf("plugin ran %q", got)
	}
	h.typ("P")
	h.waitFor("Pulse(demo)")
	// Out of scope: the plugin is not bound in the pulse view.
	if strings.Contains(h.text(), "<ctrl-o>") {
		t.Fatal("plugin shown outside its scope")
	}
}

func TestExtensionValidationAndSkins(t *testing.T) {
	if err := ValidateExtensions([]Hotkey{{Key: "ctrl-shift-x", Command: "pulse"}}, nil); err == nil {
		t.Error("bad key accepted")
	}
	if err := ValidateExtensions(nil, []Plugin{{Name: "x", Key: "f5"}}); err == nil {
		t.Error("plugin without command accepted")
	}
	if err := ValidateExtensions([]Hotkey{{Key: "f2", Command: "pulse"}}, []Plugin{{Name: "x", Key: "alt-e", Command: "vim"}}); err != nil {
		t.Error(err)
	}
	defer func() { _ = ApplySkin("default", nil) }()
	saved := colErr
	if err := ApplySkin("dracula", map[string]string{"error": "#ff0000"}); err != nil {
		t.Fatal(err)
	}
	if r, g, b := colErr.RGB(); r != 255 || g != 0 || b != 0 {
		t.Fatalf("override not applied: %v", colErr)
	}
	if err := ApplySkin("neon", nil); err == nil {
		t.Error("unknown skin accepted")
	}
	if err := ApplySkin("default", map[string]string{"nope": "red"}); err == nil {
		t.Error("unknown slot accepted")
	}
	colErr = saved
}
