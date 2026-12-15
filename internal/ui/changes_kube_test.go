package ui

import (
	"errors"
	"github.com/moexx399/infi9/internal/clipboard"
	"os"
	"path/filepath"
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
	h.waitFor("never reads Secret or ConfigMap contents")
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
	h.waitFor("5 failing, 1 pending/stale of 26")
	h.waitFor("3 open, 1 waiting for your review")
	h.snapshot("pulse")
}

func TestKubernetesTemplatesAndXray(t *testing.T) {
	kf := kube.NewDemo(time.Now())
	h := start(t, infisical.NewDemo(), func(o *Options) { o.Kube = kf })
	h.waitFor("api-gateway")
	cmd(h, "k8s")
	h.waitFor("Kubernetes(prod-eks)")
	h.waitFor("→ template")

	// The ExternalSecret that templates the operator's Secret.
	h.typ("/")
	h.typ("gateway-config")
	h.key(tcell.KeyEnter)
	h.waitFor("api-gateway prod:/ → template") // the folder, through the operator's Secret
	h.key(tcell.KeyEnter)
	h.waitFor("ExternalSecret(api/gateway-config)")
	h.waitFor("Reads:")
	h.waitFor("Secret api/api-gateway-env")
	h.waitFor("TEMPLATE")
	h.waitFor("Renders:")
	h.waitFor("DATABASE_URL, REDIS_URL")
	h.waitFor("ConfigMap api/gateway-config-tpl (nginx.conf)")
	h.waitFor("url: {{ .DATABASE_URL }}")
	h.snapshot("k8s-template")
	h.key(tcell.KeyEscape)

	// t opens the namespace flowchart of the selected resource.
	h.typ("t")
	h.waitFor("Xray(prod-eks · api · flow)")
	// Boxes, left to right: the top row is the operator → ESO template chain.
	h.waitFor("│ Connection")
	txt := h.text()
	row := ""
	for _, l := range strings.Split(txt, "\n") {
		if strings.Contains(l, "│ Connection") {
			row = l
		}
	}
	for _, want := range []string{"Connection", "──▶│ Auth", "──▶│ StaticSecret", "──▶┆ Secret"} {
		if !strings.Contains(row, want) {
			t.Fatalf("top row lacks %q:\n%s", want, row)
		}
	}
	if strings.Contains(txt, "hunter2") || strings.Contains(txt, "some-other-secret") {
		t.Fatal("chart shows a literal env value or an unrelated Secret")
	}
	h.snapshot("xray")
	// Walk right along the edges: Auth → StaticSecret → Secret → ExternalSecret.
	for i := 0; i < 4; i++ {
		h.key(tcell.KeyRight)
	}
	h.key(tcell.KeyEnter)
	h.waitFor("ExternalSecret(api/gateway-config)")
	h.waitFor("TEMPLATE")
	h.key(tcell.KeyEscape)
	h.waitFor("Xray(prod-eks · api · flow)")
	// Two more steps right: its Secret, then the Deployment using it (off
	// screen at first: the chart scrolls to it).
	h.key(tcell.KeyRight)
	h.key(tcell.KeyRight)
	h.waitFor("api/gateway")
	h.waitFor("2/2 ready")
	h.snapshot("xray-scrolled")

	// m copies Mermaid source.
	copied := make(chan string, 1)
	h.app.tv.QueueUpdateDraw(func() {
		h.app.clip = clipboard.NewOSC52Only(func(b []byte) { copied <- string(b) })
	})
	h.typ("m")
	select {
	case src := <-copied:
		if !strings.HasPrefix(src, "flowchart LR") || !strings.Contains(src, "-->") || !strings.Contains(src, "api/gateway-config") {
			t.Fatalf("mermaid = %s", src)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nothing copied")
	}
	h.waitFor("as Mermaid")

	// v switches to the tree, keeping the selection.
	h.typ("v")
	h.waitFor("Xray(prod-eks · api · tree)")
	h.waitFor("Namespace api")
	for _, want := range []string{"Connection infisical-system/infisical", "Auth api/infisical-auth", "StaticSecret api/api-gateway-env",
		"Secret api/api-gateway-env", "ExternalSecret api/gateway-config", "Secret api/gateway-config", "Deployment api/gateway",
		"Deployment api/worker", "CrashLoopBackOff", "ClusterExternalSecret registry-pull-secret", "↑ shown above",
		"template 2 key(s) from DATABASE_URL, REDIS_URL", "PKI ClusterIssuer infisical-pki"} {
		h.waitFor(want)
	}
	if !strings.Contains(h.selectedLine(), "Deployment api/gateway") {
		t.Fatalf("selection not kept: %q", h.selectedLine())
	}
	h.snapshot("xray-tree")
	h.typ("v")
	h.waitFor("Xray(prod-eks · api · flow)")

	// :xray without a namespace lists them.
	cmd(h, "xray")
	h.waitFor("Namespaces(prod-eks)")
	h.waitFor("infisical-system")
	h.waitFor("operator, ESO, cert-manager")
	h.typ("/")
	h.typ("billing")
	h.key(tcell.KeyEnter)
	h.key(tcell.KeyEnter)
	h.waitFor("Xray(prod-eks · billing · flow)")
	h.waitFor("billing/billing-env")
	h.key(tcell.KeyEnd) // the right-most box; the chart scrolls to it
	h.waitFor("billing/billing-api")
	h.waitFor("Problems[3]")
	h.waitFor("Critical Deployment billing/billing-api: can't start: Secret billing-env not found")
	h.waitFor("Note     Secret billing/stripe: unused")
}

func TestXrayWithoutPodAccess(t *testing.T) {
	kf := kube.NewDemo(time.Now())
	kf.PodsErr = errors.New(`kubectl: Error from server (Forbidden): pods is forbidden: User "x" cannot list resource "pods"`)
	h := start(t, infisical.NewDemo(), func(o *Options) { o.Kube = kf })
	h.waitFor("api-gateway")
	cmd(h, "xray api")
	h.waitFor("pods not readable, workloads not shown")
	h.key(tcell.KeyEnd)
	h.waitFor("api/gateway-config")
	if strings.Contains(h.text(), "Deployment") {
		t.Fatal("workloads without pod access")
	}
}

func TestXrayProblemsEventsExportAndClusters(t *testing.T) {
	kf := kube.NewDemo(time.Now())
	dir := t.TempDir()
	h := start(t, infisical.NewDemo(), func(o *Options) {
		o.Kube, o.KubeInPulse, o.ExportDir = kf, true, dir
		o.KubeClusters = []kube.Lister{kf, kube.NewDemoStaging(time.Now())}
		o.KubeFor = kube.DemoCluster
	})
	cmd(h, "xray api")
	h.waitFor("Problems[")
	h.waitFor("Warning  Deployment api/gateway: won't restart when gateway-config, gateway-keys changes")
	h.waitFor("old values of gateway-config (changed 2h ago)")
	h.snapshot("xray-problems")

	// p selects the problem's box; enter describes it with its problems,
	// what it uses (env/mounted) and events.
	h.typ("p")
	h.waitFor("1/")
	h.key(tcell.KeyEnter)
	h.waitFor("PROBLEMS")
	h.waitFor("EVENTS")
	txt := h.text()
	if !strings.Contains(txt, "never read by infi9") && !strings.Contains(txt, "Reload:") {
		t.Fatalf("describe:\n%s", txt)
	}
	h.key(tcell.KeyEscape)

	// e writes an SVG.
	h.typ("e")
	h.waitFor("Wrote ")
	data, err := os.ReadFile(filepath.Join(dir, "infi9-prod-eks-api.svg"))
	if err != nil || !strings.HasPrefix(string(data), "<svg ") || !strings.Contains(string(data), "api/gateway-config") {
		t.Fatalf("svg: %v %.80s", err, data)
	}

	// Describe of a failing resource shows its events.
	cmd(h, "xray billing")
	h.waitFor("Problems[3]")
	for i := 0; i < 2; i++ {
		h.key(tcell.KeyRight) // Auth, then the StaticSecret
	}
	h.key(tcell.KeyEnter)
	h.waitFor("InfisicalStaticSecret(billing/billing-env)")
	h.waitFor("ReconcileError ×41")
	h.waitFor("lacks read access to billing/prod")
	h.snapshot("k8s-events")
	h.key(tcell.KeyEscape)

	// :kctx lists clusters with their health and switches.
	cmd(h, "kctx")
	h.waitFor("Clusters(kubeconfig)")
	h.waitFor("staging-gke")
	h.snapshot("kctx")
	h.key(tcell.KeyDown)
	h.key(tcell.KeyEnter)
	h.waitFor("External Secrets, cert-manager not installed") // the staging cluster's :k8s
	if strings.Contains(h.text(), "ExternalSecret") {
		t.Fatal("staging has no External Secrets")
	}

	// :pulse checks every configured cluster.
	cmd(h, "pulse")
	h.waitFor("K8s prod-eks")
	h.waitFor("K8s staging-gke")
}
