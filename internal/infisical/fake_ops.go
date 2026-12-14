package infisical

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// FakeOps holds the fake data for syncs, rotations, audit logs, access,
// KMS and secret scanning.
type FakeOps struct {
	SecretSyncs    map[string][]SecretSync     // projectID ->
	PkiSyncs       map[string][]PkiSync        // projectID ->
	Rotations      map[string][]SecretRotation // projectID ->
	Dynamic        map[string][]DynamicSecret  // projectSlug|env|path ->
	Leases         map[string][]DynamicSecretLease
	AuditLogs      []AuditLog
	Members        map[string][]Member // projectID ->
	Roles          map[string][]ProjectRole
	Identities     []OrgIdentity
	ClientSecrets  map[string][]ClientSecret // identityID ->
	KMSKeys        map[string][]KMSKey
	Findings       map[string][]ScanFinding
	DataSources    map[string][]ScanDataSource
	Approvals      []PamAccessRequest
	ApprovalsUser  bool // false: behave like a machine identity (401)
	Decisions      []string
	OrgIdentityErr error
	Gateways       []Gateway
	Relays         []Relay
	Connections    []AppConnection
}

func (f *Fake) ops() *FakeOps {
	if f.Ops == nil {
		f.Ops = &FakeOps{}
	}
	return f.Ops
}

func dynKey(slug, env, path string) string { return slug + "|" + env + "|" + CleanPath(path) }

// ListSecretsRecursive implements API.
func (f *Fake) ListSecretsRecursive(_ context.Context, projectID, env, path string) ([]Secret, error) {
	if err := f.call("ListSecretsRecursive"); err != nil {
		return nil, err
	}
	if _, err := f.node(projectID, env, path); err != nil {
		return nil, err
	}
	base := CleanPath(path)
	var out []Secret
	paths := make([]string, 0)
	for p := range f.Tree[projectID][env] {
		if p == base || base == "/" || strings.HasPrefix(p, base+"/") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		for _, s := range f.Tree[projectID][env][p].Secrets {
			s.Value = ""
			s.Path = p
			out = append(out, s)
		}
	}
	return out, nil
}

// ListSecretValues implements API.
func (f *Fake) ListSecretValues(_ context.Context, projectID, env, path string) (map[string]string, error) {
	if err := f.call("ListSecretValues"); err != nil {
		return nil, err
	}
	if _, err := f.node(projectID, env, path); err != nil {
		return nil, err
	}
	base := CleanPath(path)
	out := map[string]string{}
	for p, n := range f.Tree[projectID][env] {
		if p == base || base == "/" || strings.HasPrefix(p, base+"/") {
			for _, s := range n.Secrets {
				out[JoinPath(p, s.Key)] = s.Value
			}
		}
	}
	return out, nil
}

// ListSecretSyncs implements API.
func (f *Fake) ListSecretSyncs(_ context.Context, projectID string) ([]SecretSync, error) {
	if err := f.call("ListSecretSyncs"); err != nil {
		return nil, err
	}
	return f.ops().SecretSyncs[projectID], nil
}

// ListPkiSyncs implements API.
func (f *Fake) ListPkiSyncs(_ context.Context, projectID string) ([]PkiSync, error) {
	if err := f.call("ListPkiSyncs"); err != nil {
		return nil, err
	}
	return f.ops().PkiSyncs[projectID], nil
}

// ListSecretRotations implements API.
func (f *Fake) ListSecretRotations(_ context.Context, projectID string) ([]SecretRotation, error) {
	if err := f.call("ListSecretRotations"); err != nil {
		return nil, err
	}
	return f.ops().Rotations[projectID], nil
}

// ListDynamicSecrets implements API.
func (f *Fake) ListDynamicSecrets(_ context.Context, slug, env, path string) ([]DynamicSecret, error) {
	if err := f.call("ListDynamicSecrets"); err != nil {
		return nil, err
	}
	return f.ops().Dynamic[dynKey(slug, env, path)], nil
}

// ListDynamicSecretLeases implements API.
func (f *Fake) ListDynamicSecretLeases(_ context.Context, slug, env, path, name string) ([]DynamicSecretLease, error) {
	if err := f.call("ListDynamicSecretLeases"); err != nil {
		return nil, err
	}
	return f.ops().Leases[dynKey(slug, env, path)+"|"+name], nil
}

// ListAuditLogs implements API.
func (f *Fake) ListAuditLogs(_ context.Context, q AuditQuery) ([]AuditLog, error) {
	if err := f.call("ListAuditLogs"); err != nil {
		return nil, err
	}
	var out []AuditLog
	for _, l := range f.ops().AuditLogs {
		if (q.ProjectID == "" || l.ProjectID == q.ProjectID) && (q.Since.IsZero() || l.CreatedAt.After(q.Since)) {
			out = append(out, l)
		}
	}
	if q.Offset >= len(out) {
		return nil, nil
	}
	out = out[q.Offset:]
	if q.Limit > 0 && len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out, nil
}

// ListProjectMembers implements API.
func (f *Fake) ListProjectMembers(_ context.Context, projectID string) ([]Member, error) {
	if err := f.call("ListProjectMembers"); err != nil {
		return nil, err
	}
	return f.ops().Members[projectID], nil
}

// ListProjectRoles implements API.
func (f *Fake) ListProjectRoles(_ context.Context, projectID string) ([]ProjectRole, error) {
	if err := f.call("ListProjectRoles"); err != nil {
		return nil, err
	}
	return f.ops().Roles[projectID], nil
}

// ListOrgIdentities implements API.
func (f *Fake) ListOrgIdentities(_ context.Context, orgID string) ([]OrgIdentity, error) {
	if err := f.call("ListOrgIdentities"); err != nil {
		return nil, err
	}
	if f.ops().OrgIdentityErr != nil {
		return nil, f.ops().OrgIdentityErr
	}
	return f.ops().Identities, nil
}

// ListClientSecrets implements API.
func (f *Fake) ListClientSecrets(_ context.Context, identityID string) ([]ClientSecret, error) {
	if err := f.call("ListClientSecrets"); err != nil {
		return nil, err
	}
	return f.ops().ClientSecrets[identityID], nil
}

// ListGateways implements API.
func (f *Fake) ListGateways(context.Context) ([]Gateway, error) {
	if err := f.call("ListGateways"); err != nil {
		return nil, err
	}
	return f.ops().Gateways, nil
}

// ListRelays implements API.
func (f *Fake) ListRelays(context.Context) ([]Relay, error) {
	if err := f.call("ListRelays"); err != nil {
		return nil, err
	}
	return f.ops().Relays, nil
}

// ListAppConnections implements API.
func (f *Fake) ListAppConnections(context.Context) ([]AppConnection, error) {
	if err := f.call("ListAppConnections"); err != nil {
		return nil, err
	}
	return f.ops().Connections, nil
}

// ListKMSKeys implements API.
func (f *Fake) ListKMSKeys(_ context.Context, projectID string) ([]KMSKey, error) {
	if err := f.call("ListKMSKeys"); err != nil {
		return nil, err
	}
	return f.ops().KMSKeys[projectID], nil
}

// ListScanFindings implements API.
func (f *Fake) ListScanFindings(_ context.Context, projectID string) ([]ScanFinding, error) {
	if err := f.call("ListScanFindings"); err != nil {
		return nil, err
	}
	return f.ops().Findings[projectID], nil
}

// ListScanDataSources implements API.
func (f *Fake) ListScanDataSources(_ context.Context, projectID string) ([]ScanDataSource, error) {
	if err := f.call("ListScanDataSources"); err != nil {
		return nil, err
	}
	return f.ops().DataSources[projectID], nil
}

// ListPamApprovals implements API.
func (f *Fake) ListPamApprovals(context.Context) ([]PamAccessRequest, error) {
	if err := f.call("ListPamApprovals"); err != nil {
		return nil, err
	}
	if !f.ops().ApprovalsUser {
		return nil, &APIError{Method: "GET", Path: "/api/v1/pam/access-requests/pending-my-approval", Status: 401, Message: "Unauthorized"}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]PamAccessRequest(nil), f.ops().Approvals...), nil
}

// DecidePamAccessRequest implements Writer.
func (f *Fake) DecidePamAccessRequest(_ context.Context, id string, approve bool, comment string) error {
	if err := f.call("DecidePamAccessRequest"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	o := f.ops()
	for i, r := range o.Approvals {
		if r.ID == id {
			verb := "rejected"
			if approve {
				verb = "approved"
			}
			o.Decisions = append(o.Decisions, fmt.Sprintf("%s %s %q", id, verb, comment))
			o.Approvals = append(o.Approvals[:i], o.Approvals[i+1:]...)
			return nil
		}
	}
	return &APIError{Method: "POST", Path: "/fake", Status: 404, Message: "Approval request not found"}
}

// Decisions returns the approve/reject calls made so far.
func (f *Fake) Decisions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ops().Decisions...)
}

func meta(kv ...string) map[string]any {
	m := map[string]any{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

// addDemoOps fills syncs, rotations, dynamic secrets, audit logs, access,
// KMS and secret scanning demo data.
func (f *Fake) addDemoOps(now time.Time) {
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	in := func(d time.Duration) time.Time { return now.Add(d) }
	day := 24 * time.Hour
	o := f.ops()

	f.Projects = append(f.Projects,
		Project{ID: "p-kms", Name: "platform-kms", Slug: "platform-kms", Description: "Envelope encryption keys", Type: ProjectKMS, CreatedAt: ago(200 * day), UpdatedAt: ago(4 * day)},
		Project{ID: "p-scan", Name: "Secret Scanning", Slug: "secret-scanning", Description: "GitHub org scanning", Type: ProjectSecretScanning, CreatedAt: ago(150 * day), UpdatedAt: ago(1 * time.Hour)},
	)
	dev, prod := &Named{Slug: "dev", Name: "Development"}, &Named{Slug: "prod", Name: "Production"}
	o.SecretSyncs = map[string][]SecretSync{
		"p-api": {
			{ID: "ss-1", Name: "gh-actions-prod", Destination: "github", IsAutoSyncEnabled: true, SyncStatus: "succeeded", LastSyncedAt: ago(20 * time.Minute), Environment: prod, Folder: &Named{Path: "/"}, Connection: &Named{Name: "github-acme", App: "github"}},
			{ID: "ss-2", Name: "aws-ssm-prod", Destination: "aws-parameter-store", IsAutoSyncEnabled: true, SyncStatus: "failed", LastSyncMessage: "AccessDeniedException: not authorized to perform ssm:PutParameter", LastSyncedAt: ago(3 * time.Hour), Environment: prod, Folder: &Named{Path: "/backend"}, Connection: &Named{Name: "aws-prod", App: "aws"}},
		},
		"p-web": {
			{ID: "ss-3", Name: "vercel-preview", Destination: "vercel", IsAutoSyncEnabled: false, SyncStatus: "succeeded", LastSyncedAt: ago(9 * day), Environment: dev, Folder: &Named{Path: "/"}, Connection: &Named{Name: "vercel", App: "vercel"}},
		},
	}
	o.PkiSyncs = map[string][]PkiSync{
		"p-pki": {
			{ID: "ps-1", Name: "acm-us-east-1", Destination: "aws-certificate-manager", IsAutoSyncEnabled: true, SyncStatus: "succeeded", LastSyncedAt: ago(2 * time.Hour), HealthStatus: "healthy", AppConnectionName: "aws-prod"},
			{ID: "ps-2", Name: "f5-edge", Destination: "f5-big-ip", IsAutoSyncEnabled: true, SyncStatus: "failed", LastSyncMessage: "connection refused: 10.2.0.15:443", LastSyncedAt: ago(26 * time.Hour), HealthStatus: "unhealthy", AppConnectionName: "f5-dc1"},
		},
	}
	o.Rotations = map[string][]SecretRotation{
		"p-api": {
			{ID: "rot-1", Name: "orders-db-password", Type: "postgres-credentials", IsAutoRotationEnabled: true, RotationInterval: 30, RotationStatus: "success", LastRotatedAt: ago(12 * day), NextRotationAt: in(18 * day), Environment: prod, Folder: &Named{Path: "/"}, Connection: &Named{Name: "orders-pg", App: "postgres"}},
			{ID: "rot-2", Name: "stripe-restricted-key", Type: "stripe-api-key", IsAutoRotationEnabled: true, RotationInterval: 90, RotationStatus: "failed", LastRotationMessage: "Stripe API: permission denied for restricted key creation", LastRotatedAt: ago(95 * day), NextRotationAt: ago(5 * day), Environment: prod, Folder: &Named{Path: "/"}, Connection: &Named{Name: "stripe", App: "stripe"}},
		},
	}
	o.Dynamic = map[string][]DynamicSecret{
		dynKey("api-gateway", "prod", "/"): {
			{ID: "dyn-1", Name: "orders-db-readonly", Type: "sql-database", DefaultTTL: "1h", MaxTTL: "24h", Status: "active", CreatedAt: ago(60 * day)},
			{ID: "dyn-2", Name: "aws-deploy-role", Type: "aws-iam", DefaultTTL: "15m", MaxTTL: "1h", Status: "failed", StatusDetails: "AssumeRole denied", RevocationFailing: true, CreatedAt: ago(20 * day)},
		},
	}
	o.Leases = map[string][]DynamicSecretLease{
		dynKey("api-gateway", "prod", "/") + "|orders-db-readonly": {
			{ID: "lease-1", ExternalEntityID: "v-infisical-ro-7f3a", Status: "active", ExpireAt: in(40 * time.Minute), CreatedAt: ago(20 * time.Minute)},
			{ID: "lease-2", ExternalEntityID: "v-infisical-ro-1c9e", Status: "active", ExpireAt: in(5 * time.Hour), CreatedAt: ago(19 * time.Hour)},
		},
	}
	mk := func(d time.Duration, project, pname, ev, class string, actor map[string]any, actorType string, md map[string]any) AuditLog {
		l := AuditLog{ID: fmt.Sprintf("al-%d", int(d.Minutes())), IPAddress: "10.0.4.21", UserAgent: "infisical-cli/0.45", ProjectID: project, ProjectName: pname, CreatedAt: ago(d)}
		l.Event.Type, l.Event.Class, l.Event.Metadata = ev, class, md
		l.Actor.Type, l.Actor.Metadata = actorType, actor
		return l
	}
	brandon := meta("email", "brandon@acme.dev", "name", "Brandon Moe")
	ci := meta("name", "ci-deployer", "identityId", "id-ci")
	o.AuditLogs = []AuditLog{
		mk(4*time.Minute, "p-api", "api-gateway", "get-secrets", "data-access", ci, "identity", meta("environment", "prod", "secretPath", "/", "numberOfSecrets", "6")),
		mk(37*time.Minute, "p-api", "api-gateway", "update-secret", "management", brandon, "user", meta("environment", "prod", "secretPath", "/", "secretKey", "STRIPE_SECRET_KEY", "secretVersion", "5")),
		mk(2*time.Hour, "p-bill", "billing", "create-secret", "management", brandon, "user", meta("environment", "staging", "secretPath", "/workers", "secretKey", "QUEUE_URL")),
		mk(5*time.Hour, "p-pki", "edge-pki", "issue-cert", "management", ci, "identity", meta("commonName", "grpc.internal.acme.dev")),
		mk(26*time.Hour, "p-api", "api-gateway", "delete-secret", "management", meta("email", "dana@acme.dev", "name", "Dana Kim"), "user", meta("environment", "dev", "secretPath", "/", "secretKey", "OLD_FLAG")),
		mk(3*day, "", "", "login-identity-universal-auth", "authentication", ci, "identity", meta("identityId", "id-ci")),
	}
	roles := []ProjectRole{
		{ID: "r-admin", Name: "Admin", Slug: "admin", Description: "Full access", CreatedAt: ago(400 * day)},
		{ID: "r-member", Name: "Developer", Slug: "member", Description: "Read/write non-prod", CreatedAt: ago(400 * day)},
		{ID: "r-viewer", Name: "Viewer", Slug: "viewer", Description: "Read only", CreatedAt: ago(400 * day)},
		{ID: "r-prod-ro", Name: "Prod read", Slug: "prod-readonly", Description: "Read prod secrets", CreatedAt: ago(100 * day)},
	}
	o.Roles = map[string][]ProjectRole{}
	o.Members = map[string][]Member{}
	for _, p := range f.Projects {
		o.Roles[p.ID] = roles
		o.Members[p.ID] = []Member{
			{Kind: "user", ID: "u-1", Name: "Brandon Moe", Email: "brandon@acme.dev", Roles: []RoleRef{{Role: "admin"}}, CreatedAt: ago(400 * day)},
			{Kind: "user", ID: "u-2", Name: "Dana Kim", Email: "dana@acme.dev", Roles: []RoleRef{{Role: "member"}, {Role: "custom", CustomRoleSlug: "prod-readonly", IsTemporary: true, TemporaryAccessEndTime: in(6 * time.Hour)}}, CreatedAt: ago(200 * day)},
			{Kind: "group", ID: "g-1", Name: "SRE", Email: "sre", Roles: []RoleRef{{Role: "admin"}}, CreatedAt: ago(300 * day)},
			{Kind: "identity", ID: "id-ci", Name: "ci-deployer", AuthMethods: []string{"universal-auth", "oidc-auth"}, Roles: []RoleRef{{Role: "custom", CustomRoleSlug: "prod-readonly"}}, CreatedAt: ago(250 * day)},
			{Kind: "identity", ID: "id-reader", Name: "infi9-reader", AuthMethods: []string{"universal-auth"}, Roles: []RoleRef{{Role: "viewer"}}, CreatedAt: ago(10 * day)},
		}
	}
	o.Identities = []OrgIdentity{
		{ID: "id-ci", Name: "ci-deployer", Role: "no-access", AuthMethods: []string{"universal-auth", "oidc-auth"}, LastLoginMethod: "universal-auth", LastLoginTime: ago(4 * time.Minute), CreatedAt: ago(250 * day)},
		{ID: "id-reader", Name: "infi9-reader", Role: "member", AuthMethods: []string{"universal-auth"}, LastLoginMethod: "universal-auth", LastLoginTime: ago(1 * time.Minute), CreatedAt: ago(10 * day)},
		{ID: "id-k8s", Name: "k8s-operator", Role: "member", AuthMethods: []string{"kubernetes-auth"}, LastLoginMethod: "kubernetes-auth", LastLoginTime: ago(30 * time.Second), CreatedAt: ago(180 * day)},
		{ID: "id-old", Name: "legacy-jenkins", Role: "member", AuthMethods: []string{"universal-auth"}, LastLoginTime: ago(140 * day), CreatedAt: ago(500 * day)},
	}
	o.ClientSecrets = map[string][]ClientSecret{
		"id-ci":     {{ID: "cs-1", Description: "GitHub Actions", Prefix: "a1b2", NumUses: 1840, TTL: int((40 * day).Seconds()), CreatedAt: ago(32 * day)}, {ID: "cs-2", Description: "old runner", Prefix: "9f8e", TTL: 0, Revoked: true, CreatedAt: ago(200 * day)}},
		"id-reader": {{ID: "cs-3", Description: "brandon laptop", Prefix: "c0ff", NumUses: 52, TTL: 0, CreatedAt: ago(10 * day)}},
		"id-old":    {{ID: "cs-4", Description: "jenkins", Prefix: "dead", NumUses: 99000, NumUsesLimit: 100000, TTL: int((365 * day).Seconds()), CreatedAt: ago(360 * day)}},
	}
	o.KMSKeys = map[string][]KMSKey{"p-kms": {
		{ID: "k-1", Name: "orders-dek-wrap", Description: "Wraps order service DEKs", KeyUsage: "encrypt-decrypt", Algorithm: "aes-256-gcm", Version: 3, HasDeleteProtection: true, CreatedAt: ago(200 * day)},
		{ID: "k-2", Name: "jwt-signing", KeyUsage: "sign-verify", Algorithm: "RSA_4096", Version: 1, CreatedAt: ago(90 * day)},
		{ID: "k-3", Name: "legacy-aes", KeyUsage: "encrypt-decrypt", Algorithm: "aes-128-gcm", Version: 1, IsDisabled: true, CreatedAt: ago(700 * day)},
	}}
	finding := func(id, rule, sev, status, repo, file string, line int, author string, d time.Duration) ScanFinding {
		fd := ScanFinding{ID: id, Rule: rule, Severity: sev, Status: status, DataSourceName: "github-acme", DataSourceType: "github", ResourceName: repo, LastDetectedAt: ago(d), CreatedAt: ago(d + day)}
		fd.Details = &struct {
			File      string `json:"file"`
			StartLine int    `json:"startLine"`
			Commit    string `json:"commit"`
			Author    string `json:"author"`
			Email     string `json:"email"`
			Link      string `json:"link"`
			Message   string `json:"message"`
		}{File: file, StartLine: line, Commit: "3f2a9c1", Author: author, Message: "wip"}
		return fd
	}
	o.Findings = map[string][]ScanFinding{"p-scan": {
		finding("sf-1", "aws-access-token", "high", "unresolved", "acme/infra", "terraform/prod.tfvars", 12, "dana", 2*time.Hour),
		finding("sf-2", "stripe-access-token", "high", "unresolved", "acme/storefront", "scripts/seed.ts", 40, "sam", 3*day),
		finding("sf-3", "generic-api-key", "medium", "false-positive", "acme/docs", "examples/config.md", 7, "brandon", 20*day),
		finding("sf-4", "slack-webhook-url", "low", "resolved", "acme/ops", "alerts.yaml", 3, "dana", 40*day),
	}}
	o.DataSources = map[string][]ScanDataSource{"p-scan": {
		{ID: "ds-1", Name: "github-acme", Type: "github", IsAutoScan: true, CreatedAt: ago(150 * day)},
		{ID: "ds-2", Name: "gitlab-legacy", Type: "gitlab", IsDisconnected: true, CreatedAt: ago(300 * day)},
	}}
	o.Approvals = []PamAccessRequest{
		{ID: "ar-1", RequesterName: "Sam Ortiz", RequesterEmail: "sam@acme.dev", Status: "pending", Justification: "INC-2240: inspect replication lag", AccountName: "orders-db-admin", AccountType: "postgres", FolderName: "prod-databases", ExpiresAt: in(50 * time.Minute), CreatedAt: ago(10 * time.Minute)},
		{ID: "ar-2", RequesterName: "Dana Kim", RequesterEmail: "dana@acme.dev", Status: "pending", Justification: "rotate kubeconfig", AccountName: "prod-cluster-admin", AccountType: "kubernetes", FolderName: "kubernetes", ExpiresAt: in(3 * time.Hour), CreatedAt: ago(1 * time.Hour)},
	}
	o.Approvals[0].RequestData.Duration = "1h"
	o.Approvals[1].RequestData.Duration = "30m"
	o.ApprovalsUser = true

	o.Relays = []Relay{
		{ID: "rl-1", Name: "relay-us-east", Host: "relay-us-east.acme.dev", Heartbeat: ago(40 * time.Second), CreatedAt: ago(200 * day)},
		{ID: "rl-2", Name: "relay-eu", Host: "relay-eu.acme.dev", Heartbeat: ago(5 * time.Hour), CreatedAt: ago(100 * day)},
	}
	o.Gateways = []Gateway{
		{ID: "gw-1", Name: "dc1-gateway", RelayID: "rl-1", Heartbeat: ago(20 * time.Second), HeartbeatTTL: 60, CLIVersion: "0.45.9", Identity: &Named{Name: "gw-dc1"}, ResourceCount: 4, CreatedAt: ago(200 * day)},
		{ID: "gw-2", Name: "k8s-gateway", DirectAddress: "10.4.0.12:8443", DirectHeartbeat: ago(10 * time.Second), HeartbeatTTL: 60, CLIVersion: "0.45.11", ResourceCount: 2, CreatedAt: ago(60 * day)},
		{ID: "gw-3", Name: "dc2-gateway", RelayID: "rl-2", Heartbeat: ago(3 * time.Hour), HeartbeatTTL: 60, CLIVersion: "0.41.2", ResourceCount: 1, CreatedAt: ago(300 * day)},
		{ID: "gw-4", Name: "new-gateway", CreatedAt: ago(1 * day)},
	}
	rot := func(status, msg string, next time.Time) *struct {
		RotationStatus      string    `json:"rotationStatus"`
		LastRotationMessage string    `json:"lastRotationMessage"`
		NextRotationAt      time.Time `json:"nextRotationAt"`
	} {
		return &struct {
			RotationStatus      string    `json:"rotationStatus"`
			LastRotationMessage string    `json:"lastRotationMessage"`
			NextRotationAt      time.Time `json:"nextRotationAt"`
		}{status, msg, next}
	}
	o.Connections = []AppConnection{
		{ID: "ac-gh", Name: "github-acme", App: "github", Method: "app", CreatedAt: ago(300 * day)},
		{ID: "ac-aws", Name: "aws-prod", App: "aws", Method: "assume-role", IsAutoRotationEnabled: true, Rotation: rot("success", "", in(20*day)), CreatedAt: ago(250 * day)},
		{ID: "ac-pg", Name: "orders-pg", App: "postgres", Method: "username-and-password", GatewayID: "gw-3", CreatedAt: ago(120 * day)},
		{ID: "ac-stripe", Name: "stripe", App: "stripe", Method: "api-key", IsAutoRotationEnabled: true, Rotation: rot("failed", "Stripe: restricted key lacks rak_write", ago(2*day)), CreatedAt: ago(90 * day)},
		{ID: "ac-f5", Name: "f5-dc1", App: "f5-big-ip", Method: "basic-auth", GatewayID: "gw-1", CreatedAt: ago(80 * day)},
		{ID: "ac-vercel", Name: "vercel", App: "vercel", Method: "api-token", Project: &Named{Name: "web-frontend"}, CreatedAt: ago(30 * day)},
	}
	// Wire syncs and rotations to their connections.
	for _, list := range o.SecretSyncs {
		for i := range list {
			for _, c := range o.Connections {
				if list[i].Connection != nil && list[i].Connection.Name == c.Name {
					list[i].Connection.ID = c.ID
				}
			}
		}
	}
	for _, list := range o.Rotations {
		for i := range list {
			for _, c := range o.Connections {
				if list[i].Connection != nil && list[i].Connection.Name == c.Name {
					list[i].Connection.ID = c.ID
				}
			}
		}
	}
	for _, list := range o.PkiSyncs {
		for i := range list {
			for _, c := range o.Connections {
				if list[i].AppConnectionName == c.Name {
					list[i].ConnectionID = c.ID
				}
			}
		}
	}
}
