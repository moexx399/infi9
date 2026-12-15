package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/moexx399/infi9/internal/kube"
)

func userDemo() *infisical.Fake {
	f := infisical.NewDemo()
	f.Who = infisical.Identity{Kind: "user", ID: "u-dana", Name: "dana@acme.dev", OrgID: "org-1", OrgName: "Acme Corp"}
	return f
}

func TestChangeRequests(t *testing.T) {
	fake := userDemo()
	h := start(t, fake, func(o *Options) { o.Project, o.Env = "api-gateway", "prod" })
	h.waitFor("DATABASE_URL")
	h.typ("R")
	h.waitFor("ChangeRequests(api-gateway, open)")
	h.waitFor("Rotate JWT key after INC-2231")
	h.waitFor("+1 ~3 -1")
	h.waitFor("1/2")
	h.waitFor("review") // dana is an approver and has not reviewed
	h.waitFor("2 change request(s), 1 waiting for your review")
	if strings.Contains(h.text(), "Move to new Sentry") {
		t.Fatal("merged request shown in open view")
	}
	h.snapshot("changes")
	h.typ("s")
	h.waitFor("Move to new Sentry")
	h.typ("s")
	h.waitGone("Move to new Sentry")

	h.key(tcell.KeyEnter)
	h.waitFor("Change(api-gateway prod:/)")
	h.waitFor("JWT_SIGNING_KEY")
	h.waitFor("value changed")
	h.waitFor("v7→v8") // DATABASE_URL changed since the request
	h.waitFor("comment, tags")
	h.waitFor("OTEL_EXPORTER_OTLP_ENDPOINT")
	h.waitFor("LEGACY_CHECKOUT")
	if strings.Contains(h.text(), "prd-a7710e44c2") || strings.Contains(h.text(), "prd-41e9b0c3f8") {
		t.Fatal("values shown before v")
	}
	if fake.CallCount("GetChangeRequestValues") != 0 {
		t.Fatal("values fetched before v")
	}
	h.snapshot("change-diff")
	h.typ("v")
	h.waitFor("prd-a7710e44c2")
	h.waitFor("prd-41e9b0c3f8")
	h.typ("v")
	h.waitGone("prd-a7710e44c2")

	h.typ("d")
	h.waitFor("ChangeRequest(rotate-jwt-and-bump-pool)")
	h.waitFor("prod-two-eyes (2 approval(s) required, hard enforcement)")
	h.waitFor("lgtm")
	h.key(tcell.KeyEscape)

	h.typ("a")
	h.waitFor("Approve \"Rotate JWT key")
	h.typ("ship it")
	h.key(tcell.KeyEnter)
	h.waitFor("approved. Merging stays in the Infisical web app.")
	if r := fake.ChangeReviews(); len(r) != 1 || r[0] != `cr-101 approved "ship it"` {
		t.Fatalf("reviews = %v", r)
	}
	h.typ("r")
	h.waitFor("Reject")
	h.key(tcell.KeyEscape)
	if len(fake.ChangeReviews()) != 1 {
		t.Fatal("cancelled reject sent")
	}
}

func TestChangeRequestsValuesDroppedOnLeave(t *testing.T) {
	fake := userDemo()
	h := start(t, fake, func(o *Options) { o.Project, o.Env = "api-gateway", "prod" })
	h.waitFor("DATABASE_URL")
	cmd(h, "cr")
	h.waitFor("Rotate JWT key")
	h.key(tcell.KeyEnter)
	h.waitFor("JWT_SIGNING_KEY")
	h.typ("v")
	h.waitFor("prd-a7710e44c2")
	h.key(tcell.KeyEscape)
	h.waitFor("ChangeRequests(")
	h.key(tcell.KeyEnter)
	h.waitFor("JWT_SIGNING_KEY")
	time.Sleep(100 * time.Millisecond)
	if strings.Contains(h.text(), "prd-a7710e44c2") {
		t.Fatal("values survived leaving the view")
	}
}

func TestChangeRequestsAllProjectsAndReadOnly(t *testing.T) {
	fake := userDemo()
	h := start(t, fake, func(o *Options) { o.ReadOnly = true })
	h.waitFor("api-gateway")
	cmd(h, "cr")
	h.waitFor("ChangeRequests(all projects, open)")
	h.waitFor("New webhook secret")
	h.waitFor("0/2 ✗1")
	h.typ("/")
	h.typ("webhook")
	h.key(tcell.KeyEnter)
	h.key(tcell.KeyEnter)
	h.waitFor("STRIPE_WEBHOOK_SECRET")
	h.typ("a")
	h.waitFor("reviews are disabled")
	if fake.CallCount("ReviewChangeRequest") != 0 {
		t.Fatal("review sent in read-only mode")
	}
}

func TestChangeRequestsMachineIdentity(t *testing.T) {
	h := start(t, infisical.NewDemo(), func(o *Options) { o.Project = "api-gateway" })
	h.waitFor("Environments(api-gateway)")
	cmd(h, "cr")
	h.waitFor("change requests need a user login")
}

func TestKubernetesView(t *testing.T) {
	kf := kube.NewDemo(time.Now())
	h := start(t, infisical.NewDemo(), func(o *Options) { o.Kube = kf })
	h.waitFor("api-gateway")
	cmd(h, "k8s")
	h.waitFor("Kubernetes(prod-eks)")
	h.waitFor("StaticSecret")
	h.waitFor("billing-env")
	h.waitFor("failed to fetch")
	h.waitFor("stale")
	h.waitFor("deprecated: migrate")
	h.waitFor("StaticSecretPush")
	h.waitFor("DynamicSecretLease")
	h.waitFor("on deprecated v1alpha1 CRDs")
	h.snapshot("k8s")
	txt := h.text()
	if strings.Index(txt, "billing-env") > strings.Index(txt, "api-gateway-env") {
		t.Fatal("failing resources should come first")
	}
	h.typ("A") // hide auth/connections
	h.waitGone("infisical-system")
	h.typ("A")
	h.waitFor("infisical-system")

	// External Secrets and cert-manager resources backed by Infisical,
	// without the Vault store and Let's Encrypt issuer.
	h.waitFor("ExternalSecret")
	h.waitFor("ClusterSecretStore")
	h.waitFor("PKI ClusterIssuer")
	h.waitFor("expires in")
	h.waitFor("billing-mtls")
	txt = h.text()
	for _, gone := range []string{"legacy-vault-creds", "letsencrypt-prod", "marketing-site"} {
		if strings.Contains(txt, gone) {
			t.Fatalf("%s does not use Infisical", gone)
		}
	}
	h.typ("f") // operator only
	h.waitFor("Kubernetes(prod-eks · Infisical operator)")
	h.waitGone("gateway-tls-keys")
	h.typ("f") // External Secrets
	h.waitFor("Kubernetes(prod-eks · External Secrets)")
	h.waitFor("gateway-tls-keys")
	h.waitGone("api-gateway-env")
	h.snapshot("k8s-eso")
	h.typ("f") // cert-manager
	h.waitFor("Kubernetes(prod-eks · cert-manager)")
	h.waitFor("gateway-internal-tls")
	h.waitGone("gateway-tls-keys")
	h.snapshot("k8s-certmanager")
	h.typ("/")
	h.typ("gateway-internal-tls")
	h.key(tcell.KeyEnter)
	h.key(tcell.KeyEnter)
	h.waitFor("Certificate(api/gateway-internal-tls)")
	h.waitFor("cert-manager.io/v1")
	h.waitFor("PKI ClusterIssuer infisical-pki")
	h.waitFor("application internal-services, profile tls-server-90d")
	h.waitFor("gateway.api.svc.cluster.local")
	h.waitFor("Not after")
	h.key(tcell.KeyEscape)
	h.key(tcell.KeyEscape) // clear the filter
	h.typ("f")             // back to all
	h.waitFor("Kubernetes(prod-eks)")

	h.typ("/")
	h.typ("gateway-tls-keys")
	h.key(tcell.KeyEnter)
	h.key(tcell.KeyEnter)
	h.waitFor("ExternalSecret(api/gateway-tls-keys)")
	h.waitFor("ClusterSecretStore infisical")
	h.waitFor("backend/REDIS_URL")
	h.snapshot("k8s-eso-describe")
	h.key(tcell.KeyEscape)
	h.typ("o")
	h.waitFor("Secrets(prod:/)")
	h.key(tcell.KeyEscape)
	h.key(tcell.KeyEscape)
	h.waitFor("Kubernetes(prod-eks)")

	h.typ("/")
	h.typ("api-gateway-env")
	h.key(tcell.KeyEnter)
	h.key(tcell.KeyEnter)
	h.waitFor("InfisicalStaticSecret(api/api-gateway-env)")
	h.waitFor("secrets.infisical.com/v1beta1")
	h.waitFor("2 deployment(s): api/gateway, api/worker")
	h.waitFor("LastReconcileStatus")
	h.waitFor("never reads Kubernetes Secrets")
	h.snapshot("k8s-describe")
	h.key(tcell.KeyEscape)
	h.typ("o")
	h.waitFor("Secrets(prod:/)")
	h.waitFor("DATABASE_URL")
}

func TestKubernetesConsumersOfFolder(t *testing.T) {
	kf := kube.NewDemo(time.Now())
	h := start(t, infisical.NewDemo(), func(o *Options) { o.Kube = kf; o.Project, o.Env, o.Path = "api-gateway", "prod", "/backend" })
	h.waitFor("Secrets(prod:/backend)")
	h.typ("K")
	h.waitFor("Kubernetes(prod-eks → api-gateway prod:/backend)")
	h.waitFor("api-gateway-backend") // recursive source on /backend, matched by project ID
	h.waitFor("gateway-tls-keys")    // ExternalSecret through a recursive ClusterSecretStore on /
	if strings.Contains(h.text(), "api-gateway-env") {
		t.Fatal("non-recursive / source should not match /backend")
	}
	if strings.Contains(h.text(), "infisical-system") || strings.Contains(h.text(), "ClusterSecretStore ") {
		t.Fatal("auth/connections/stores shown in folder filter")
	}
}

func TestKubernetesNotInstalledAndPulse(t *testing.T) {
	kf := kube.NewDemo(time.Now())
	h := start(t, userDemo(), func(o *Options) { o.Kube = kf; o.KubeInPulse = true })
	h.waitFor("api-gateway")
	cmd(h, "pulse")
	h.waitFor("Kubernetes")
	h.waitFor("5 failing, 1 pending/stale of 24")
	h.waitFor("3 open, 1 waiting for your review")
	h.snapshot("pulse")
}
