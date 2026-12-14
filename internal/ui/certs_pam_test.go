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
	h.typ("a")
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

	h.typ("s")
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
