package ui

import (
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/clipboard"
	"github.com/moexx399/infi9/internal/infisical"
)

func TestProjectsListShowsAllTypes(t *testing.T) {
	h := start(t, infisical.NewDemo(), nil)
	h.waitFor("edge-pki")
	h.waitFor("Privileged Access")
	txt := h.text()
	for _, want := range []string{"secrets", "certificates", "pam"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("type %q missing:\n%s", want, txt)
		}
	}
	// Secret projects sort first, so the cursor starts on one.
	h.key(tcell.KeyEnter)
	h.waitFor("Environments(api-gateway)")
}

func TestCertificatesFlow(t *testing.T) {
	fake := infisical.NewDemo()
	h := start(t, fake, func(o *Options) { o.Project = "edge-pki" })
	h.waitFor("Certificates(edge-pki)")
	h.waitFor("api.acme.dev")
	h.waitFor("edge-pki (certificates)") // header
	h.snapshot("certificates")
	txt := h.text()
	// Soonest expiry first: the expired cert (-35d) sorts above api (10d).
	if strings.Index(txt, "legacy.acme.dev") > strings.Index(txt, "api.acme.dev") {
		t.Fatalf("certificates not sorted by expiry:\n%s", txt)
	}
	if strings.Contains(txt, "BEGIN CERTIFICATE") {
		t.Fatal("PEM shown in the list")
	}

	h.typ("/")
	h.typ("^api")
	h.key(tcell.KeyEnter)
	h.waitGone("www.acme.dev")
	h.key(tcell.KeyEnter)
	h.waitFor("Describe(api.acme.dev)")
	h.waitFor("server_auth")
	h.waitFor("infi9 never reads it")
	if fake.CallCount("GetCertificatePEM") != 0 {
		t.Fatal("PEM fetched before it was asked for")
	}
	h.typ("p")
	h.waitFor("BEGIN CERTIFICATE")
	h.snapshot("certificate-describe")
	h.key(tcell.KeyEscape)
	h.waitFor("Certificates(edge-pki)")

	// CAs, then a CA's certificates.
	h.key(tcell.KeyEscape) // clear filter
	h.typ("C")
	h.waitFor("CAs(edge-pki)")
	h.waitFor("acme-edge-int")
	h.waitFor("intermediate")
	h.typ("/")
	h.typ("edge-int")
	h.key(tcell.KeyEnter)
	h.key(tcell.KeyEnter)
	h.waitFor("ca:acme-edge-int")
	h.waitFor("payments-svc")
	h.waitGone("www.acme.dev") // issued by letsencrypt
}

func TestCertificateCopyPEM(t *testing.T) {
	h := start(t, infisical.NewDemo(), func(o *Options) { o.Project = "edge-pki" })
	copied := make(chan string, 1)
	h.app.tv.QueueUpdateDraw(func() {
		h.app.clip = clipboard.NewOSC52Only(func(b []byte) { copied <- string(b) })
	})
	h.waitFor("api.acme.dev")
	h.typ("c")
	h.waitFor("Copied")
	got := <-copied
	if strings.Count(got, "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("expected certificate + chain, got %q", got)
	}
}

func TestProfilesAndAlertsCommands(t *testing.T) {
	h := start(t, infisical.NewDemo(), nil)
	h.waitFor("api-gateway")
	h.typ(":")
	h.typ("profiles")
	h.key(tcell.KeyEnter)
	h.waitFor("Profiles(edge-pki)")
	h.waitFor("internal-mtls")
	h.typ(":")
	h.typ("alerts")
	h.key(tcell.KeyEnter)
	h.waitFor("Alerts(edge-pki)")
	h.waitFor("expiring-30d")
	h.waitFor("slack,pagerduty")
	// esc walks back to the certificates, then projects.
	h.key(tcell.KeyEscape)
	h.waitFor("Certificates(edge-pki)")
	h.key(tcell.KeyEscape)
	h.waitFor("Projects")
}

func TestPamFlow(t *testing.T) {
	fake := infisical.NewDemo()
	h := start(t, fake, nil)
	h.waitFor("api-gateway")
	if fake.CallCount("ListPamAccounts") != 0 {
		t.Fatal("PAM called before the PAM project was opened (it bootstraps the project server-side)")
	}
	h.typ(":")
	h.typ("pam")
	h.key(tcell.KeyEnter)
	h.waitFor("Accounts(all folders)")
	h.waitFor("orders-db-admin")
	h.waitFor("blocked: missing-gateway")
	h.waitFor("approval,mfa,reason")
	h.snapshot("pam-accounts")

	h.key(tcell.KeyEnter) // first row: kubernetes/prod-cluster-admin
	h.waitFor("Describe(prod-cluster-admin)")
	h.waitFor("never requests them")
	h.key(tcell.KeyEscape)

	h.typ("f")
	h.waitFor("Folders(Privileged Access)")
	h.waitFor("linux-servers/")
	h.typ("/")
	h.typ("linux")
	h.key(tcell.KeyEnter)
	h.key(tcell.KeyEnter)
	h.waitFor("Accounts(linux-servers)")
	h.waitFor("bastion-ops")
	h.waitGone("orders-db-admin")

	h.typ("S")
	h.waitFor("Sessions(Privileged Access)")
	h.waitFor("INC-2231")
	h.snapshot("pam-sessions")
	h.key(tcell.KeyEnter) // newest first: the active session
	h.waitFor("Session(orders-db-admin)")
	h.waitFor("10.0.4.21")
}

func TestPamWithoutAccess(t *testing.T) {
	fake := infisical.NewDemo()
	fake.PAM = nil
	h := start(t, fake, func(o *Options) { o.Project = "Privileged Access" })
	h.waitFor("Accounts(all folders)")
	h.waitFor("lacks permission")
}

func TestSecretCommandsRefuseOtherProjectTypes(t *testing.T) {
	h := start(t, infisical.NewDemo(), func(o *Options) { o.Project = "edge-pki" })
	h.waitFor("api.acme.dev")
	h.typ(":")
	h.typ("sec dev:/")
	h.key(tcell.KeyEnter)
	h.waitFor("is a certificates project")
}

func TestApplications(t *testing.T) {
	h := start(t, infisical.NewDemo(), func(o *Options) { o.Project = "edge-pki" })
	h.waitFor("api.acme.dev")
	h.waitFor("APPLICATION")
	h.typ("a")
	h.waitFor("Applications(edge-pki)")
	h.waitFor("payments-platform")
	h.waitFor("data-warehouse")
	h.snapshot("applications")
	// Sorted by name: data-warehouse, payments-platform, storefront.
	h.typ("j")
	h.key(tcell.KeyEnter)
	h.waitFor("app:payments-platform")
	h.waitFor("payments-svc")
	h.waitGone("www.acme.dev")
	h.key(tcell.KeyEscape)
	h.waitFor("Applications(edge-pki)")
	h.typ("o")
	h.waitFor("Profiles(edge-pki app:payments-platform)")
	h.waitFor("internal-mtls")
	h.waitGone("public-web")
}

func TestStartPamSessionRunsCLI(t *testing.T) {
	ran := make(chan []string, 1)
	h := start(t, infisical.NewDemo(), func(o *Options) {
		o.Project = "Privileged Access"
		o.Exec = func(name string, args []string) error {
			ran <- append([]string{name}, args...)
			return nil
		}
	})
	h.waitFor("orders-db-admin")
	h.typ("/")
	h.typ("orders-db-admin")
	h.key(tcell.KeyEnter)
	h.waitGone("bastion-ops")
	h.typ("s")
	h.waitFor("Start session(orders-db-admin)")
	h.waitFor("needs approval")
	h.waitFor("Reason (required)")
	h.snapshot("pam-start")

	// Keys go to the form, not the app: ':' and 'S' are text here.
	h.key(tcell.KeyCtrlU)
	h.typ("30m")
	h.key(tcell.KeyTab)
	h.typ("INC-42: fix S:lock")
	h.key(tcell.KeyTab) // target
	h.key(tcell.KeyTab) // port
	h.key(tcell.KeyTab) // Start
	h.key(tcell.KeyEnter)
	h.waitFor("session for orders-db-admin ended")
	got := <-ran
	want := []string{"infisical", "pam", "access", "/prod-databases/orders-db-admin", "--duration", "30m", "--reason", "INC-42: fix S:lock", "--domain", "https://demo.infisical.local/api"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("ran %q\nwant %q", got, want)
	}
}

func TestStartPamSessionValidation(t *testing.T) {
	h := start(t, infisical.NewDemo(), func(o *Options) {
		o.Project = "Privileged Access"
		o.Exec = func(string, []string) error { t.Error("CLI ran"); return nil }
	})
	h.waitFor("orders-db-admin")
	// Blocked accounts never open the form.
	h.typ("/")
	h.typ("billing-mysql")
	h.key(tcell.KeyEnter)
	h.waitGone("bastion-ops")
	h.typ("s")
	h.waitFor("cannot launch sessions: missing-gateway")

	// A required reason is enforced; esc cancels the form.
	h.key(tcell.KeyEscape) // clear filter
	h.typ("/")
	h.typ("orders-db-admin")
	h.key(tcell.KeyEnter)
	h.waitGone("bastion-ops")
	h.typ("s")
	h.waitFor("Start session(orders-db-admin)")
	for i := 0; i < 4; i++ {
		h.key(tcell.KeyTab)
	}
	h.key(tcell.KeyEnter)
	h.waitFor("this account requires a reason")
	h.key(tcell.KeyEscape)
	h.waitFor("Accounts(all folders)")
}
