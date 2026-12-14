package infisical

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"time"
)

// fingerprint renders a colon-separated SHA-256 like Infisical does.
func fingerprint(s string) string {
	sum := sha256.Sum256([]byte(s))
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// FakeCertProject holds Certificate Manager data for one fake project.
type FakeCertProject struct {
	Certificates []Certificate
	PEMs         map[string]CertificatePEM
	CAs          []CA
	Profiles     []CertProfile
	Alerts       []CertAlert
	Applications []CertApplication
	// ProfileApps maps profile ID -> application IDs it is attached to.
	ProfileApps map[string][]string
}

// FakePAM holds the fake organization's PAM data.
type FakePAM struct {
	Folders  []PamFolder
	Accounts []PamAccount
	Sessions []PamSession
}

func (f *Fake) certProject(id string) (*FakeCertProject, error) {
	cp, ok := f.Certs[id]
	if !ok {
		return nil, &APIError{Method: "GET", Path: "/fake", Status: 400, Message: "Invalid Certificate Manager project."}
	}
	return cp, nil
}

// ListCertificates implements API.
func (f *Fake) ListCertificates(_ context.Context, projectID string) ([]Certificate, error) {
	if err := f.call("ListCertificates"); err != nil {
		return nil, err
	}
	cp, err := f.certProject(projectID)
	if err != nil {
		return nil, err
	}
	return append([]Certificate(nil), cp.Certificates...), nil
}

// GetCertificate implements API.
func (f *Fake) GetCertificate(_ context.Context, projectID, id string) (Certificate, error) {
	if err := f.call("GetCertificate"); err != nil {
		return Certificate{}, err
	}
	cp, err := f.certProject(projectID)
	if err != nil {
		return Certificate{}, err
	}
	for _, c := range cp.Certificates {
		if c.ID == id {
			return c, nil
		}
	}
	return Certificate{}, &APIError{Method: "GET", Path: "/fake", Status: 404, Message: "Certificate not found"}
}

// GetCertificatePEM implements API.
func (f *Fake) GetCertificatePEM(_ context.Context, projectID, id string) (CertificatePEM, error) {
	if err := f.call("GetCertificatePEM"); err != nil {
		return CertificatePEM{}, err
	}
	cp, err := f.certProject(projectID)
	if err != nil {
		return CertificatePEM{}, err
	}
	pem, ok := cp.PEMs[id]
	if !ok {
		return CertificatePEM{}, &APIError{Method: "GET", Path: "/fake", Status: 404, Message: "Certificate not found"}
	}
	return pem, nil
}

// ListCAs implements API.
func (f *Fake) ListCAs(_ context.Context, projectID string) ([]CA, error) {
	if err := f.call("ListCAs"); err != nil {
		return nil, err
	}
	cp, err := f.certProject(projectID)
	if err != nil {
		return nil, err
	}
	return append([]CA(nil), cp.CAs...), nil
}

// ListCertProfiles implements API.
func (f *Fake) ListCertProfiles(_ context.Context, projectID, applicationID string) ([]CertProfile, error) {
	if err := f.call("ListCertProfiles"); err != nil {
		return nil, err
	}
	cp, err := f.certProject(projectID)
	if err != nil {
		return nil, err
	}
	var out []CertProfile
	for _, p := range cp.Profiles {
		if applicationID == "" || contains(cp.ProfileApps[p.ID], applicationID) {
			out = append(out, p)
		}
	}
	return out, nil
}

// ListCertApplications implements API.
func (f *Fake) ListCertApplications(_ context.Context, projectID string) ([]CertApplication, error) {
	if err := f.call("ListCertApplications"); err != nil {
		return nil, err
	}
	cp, err := f.certProject(projectID)
	if err != nil {
		return nil, err
	}
	return append([]CertApplication(nil), cp.Applications...), nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// ListCertAlerts implements API.
func (f *Fake) ListCertAlerts(_ context.Context, projectID string) ([]CertAlert, error) {
	if err := f.call("ListCertAlerts"); err != nil {
		return nil, err
	}
	cp, err := f.certProject(projectID)
	if err != nil {
		return nil, err
	}
	return append([]CertAlert(nil), cp.Alerts...), nil
}

func (f *Fake) pam() (*FakePAM, error) {
	if f.PAM == nil {
		return nil, &APIError{Method: "GET", Path: "/fake", Status: 403, Message: "You are not allowed to access PAM", Kind: "PermissionDenied"}
	}
	return f.PAM, nil
}

// ListPamFolders implements API.
func (f *Fake) ListPamFolders(context.Context) ([]PamFolder, error) {
	if err := f.call("ListPamFolders"); err != nil {
		return nil, err
	}
	p, err := f.pam()
	if err != nil {
		return nil, err
	}
	return append([]PamFolder(nil), p.Folders...), nil
}

// ListPamAccounts implements API.
func (f *Fake) ListPamAccounts(_ context.Context, folderID string) ([]PamAccount, error) {
	if err := f.call("ListPamAccounts"); err != nil {
		return nil, err
	}
	p, err := f.pam()
	if err != nil {
		return nil, err
	}
	var out []PamAccount
	for _, a := range p.Accounts {
		if folderID == "" || a.FolderID == folderID {
			out = append(out, a)
		}
	}
	return out, nil
}

// ListPamSessions implements API.
func (f *Fake) ListPamSessions(context.Context) ([]PamSession, error) {
	if err := f.call("ListPamSessions"); err != nil {
		return nil, err
	}
	p, err := f.pam()
	if err != nil {
		return nil, err
	}
	return append([]PamSession(nil), p.Sessions...), nil
}

// addDemoCertsAndPAM adds a Certificate Manager project and a PAM project.
func (f *Fake) addDemoCertsAndPAM(now time.Time) {
	day := 24 * time.Hour
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	in := func(d time.Duration) time.Time { return now.Add(d) }

	f.Projects = append(f.Projects,
		Project{ID: "p-pki", Name: "edge-pki", Slug: "edge-pki", Description: "TLS for public + internal edges", Type: ProjectCertManager, CreatedAt: ago(300 * day), UpdatedAt: ago(3 * time.Hour)},
		Project{ID: "p-pam", Name: "Privileged Access", Slug: "privileged-access", Description: "Databases, servers and clusters", Type: ProjectPAM, CreatedAt: ago(120 * day), UpdatedAt: ago(20 * time.Minute)},
	)

	root := CA{ID: "ca-root", Name: "acme-root", FriendlyName: "Acme Root CA", CommonName: "Acme Root CA", Type: "root", Status: "active", KeyAlgorithm: "EC_secp384r1", DN: "CN=Acme Root CA,O=Acme Corp,C=US", SerialNumber: "1a2b3c4d", MaxPathLength: -1, NotBefore: ago(700 * day), NotAfter: in(3000 * day), CreatedAt: ago(700 * day)}
	inter := CA{ID: "ca-int", Name: "acme-edge-int", FriendlyName: "Acme Edge Issuing CA", CommonName: "Acme Edge Issuing CA", Type: "intermediate", Status: "active", KeyAlgorithm: "EC_prime256v1", DN: "CN=Acme Edge Issuing CA,O=Acme Corp,C=US", SerialNumber: "5e6f7a8b", ParentCAID: "ca-root", MaxPathLength: 0, EnableDirectIssuance: true, NotBefore: ago(300 * day), NotAfter: in(800 * day), CreatedAt: ago(300 * day)}
	acme := CA{ID: "ca-le", Name: "letsencrypt", FriendlyName: "Let's Encrypt", CommonName: "", Type: "acme", Status: "active", KeyAlgorithm: "", CreatedAt: ago(200 * day)}

	type spec struct {
		cn, status, profile, profileID, ca, caID, key, source, app string
		notBefore, notAfter                                        time.Time
		sans                                                       string
	}
	specs := []spec{
		{"api.acme.dev", "active", "public-web", "prof-web", "letsencrypt", "ca-le", "EC_prime256v1", "issued", "app-store", ago(80 * day), in(10 * day), "api.acme.dev"},
		{"www.acme.dev", "active", "public-web", "prof-web", "letsencrypt", "ca-le", "EC_prime256v1", "issued", "app-store", ago(30 * day), in(60 * day), "www.acme.dev, acme.dev"},
		{"grpc.internal.acme.dev", "active", "internal-mtls", "prof-mtls", "acme-edge-int", "ca-int", "EC_prime256v1", "issued", "app-pay", ago(5 * day), in(25 * day), "grpc.internal.acme.dev"},
		{"payments-svc", "active", "internal-mtls", "prof-mtls", "acme-edge-int", "ca-int", "RSA_2048", "issued", "app-pay", ago(40 * day), in(325 * day), "payments-svc.default.svc"},
		{"legacy.acme.dev", "expired", "public-web", "prof-web", "letsencrypt", "ca-le", "RSA_2048", "imported", "app-store", ago(400 * day), ago(35 * day), "legacy.acme.dev"},
		{"vpn.acme.dev", "revoked", "internal-mtls", "prof-mtls", "acme-edge-int", "ca-int", "RSA_4096", "issued", "", ago(100 * day), in(265 * day), "vpn.acme.dev"},
		{"ldap.corp.acme.dev", "active", "", "", "", "", "RSA_3072", "discovered", "", ago(500 * day), in(200 * day), "ldap.corp.acme.dev"},
	}
	appNames := map[string]string{"app-store": "storefront", "app-pay": "payments-platform"}
	cp := &FakeCertProject{PEMs: map[string]CertificatePEM{}, CAs: []CA{root, inter, acme}}
	cp.Applications = []CertApplication{
		{ID: "app-pay", Name: "payments-platform", Description: "Payments services and mTLS mesh", ProfileCount: 1, MemberCount: 4, CertificateCount: 2, IsMember: true, CreatedAt: ago(150 * day), UpdatedAt: ago(2 * day)},
		{ID: "app-store", Name: "storefront", Description: "Public web properties", ProfileCount: 1, MemberCount: 7, CertificateCount: 3, IsMember: false, CreatedAt: ago(220 * day), UpdatedAt: ago(9 * day)},
		{ID: "app-data", Name: "data-warehouse", Description: "", ProfileCount: 0, MemberCount: 2, CertificateCount: 0, IsMember: false, CreatedAt: ago(10 * day), UpdatedAt: ago(10 * day)},
	}
	cp.ProfileApps = map[string][]string{"prof-web": {"app-store"}, "prof-mtls": {"app-pay"}}
	for i, s := range specs {
		id := fmt.Sprintf("cert-%d", i+1)
		serial := fmt.Sprintf("%02x:%02x:7f:3a:%02x", i*17, i*31+5, i*7+2)
		c := Certificate{
			ID: id, CommonName: s.cn, Status: s.status, SerialNumber: serial,
			NotBefore: s.notBefore, NotAfter: s.notAfter, AltNames: s.sans,
			KeyUsages: []string{"digital_signature", "key_encipherment"}, ExtendedKeyUsages: []string{"server_auth"},
			KeyAlgorithm: s.key, SignatureAlgorithm: "ECDSA-SHA256", CAID: s.caID, CAName: s.ca,
			ProfileID: s.profileID, ProfileName: s.profile, Source: s.source, EnrollmentType: "api",
			ApplicationID: s.app, ApplicationName: appNames[s.app],
			FingerprintSHA256: fingerprint(s.cn), HasPrivateKey: s.source == "issued", RenewBeforeDays: 14,
			SubjectOrg: "Acme Corp", SubjectCountry: "US", CreatedAt: s.notBefore, UpdatedAt: s.notBefore,
		}
		if s.status == "revoked" {
			c.RevokedAt = ago(3 * day)
		}
		if s.profileID == "prof-mtls" {
			c.ExtendedKeyUsages = []string{"server_auth", "client_auth"}
		}
		cp.Certificates = append(cp.Certificates, c)
		cp.PEMs[id] = CertificatePEM{
			Certificate:      fmt.Sprintf("-----BEGIN CERTIFICATE-----\nMIIB%sdemo%02dQ2VydGlmaWNhdGUgZm9yIA==\n-----END CERTIFICATE-----", "kTCCATegAwIBAgIU", i),
			CertificateChain: "-----BEGIN CERTIFICATE-----\nMIIBzDCCAXKgAwIBAgIUIssuingCAdemo==\n-----END CERTIFICATE-----",
			SerialNumber:     serial,
		}
	}
	cp.Profiles = []CertProfile{
		{ID: "prof-web", Slug: "public-web", Description: "Public TLS via ACME", EnrollmentType: "api", IssuerType: "ca", CAID: "ca-le", CertificateAuthority: &CertProfileCA{Name: "letsencrypt"}, Metrics: &CertProfileMetrics{Total: 3, Active: 2, Expired: 1, Expiring: 1}, CreatedAt: ago(200 * day)},
		{ID: "prof-mtls", Slug: "internal-mtls", Description: "Service-to-service mTLS", EnrollmentType: "est", IssuerType: "ca", CAID: "ca-int", CertificateAuthority: &CertProfileCA{Name: "acme-edge-int"}, Metrics: &CertProfileMetrics{Total: 3, Active: 2, Expiring: 1, Revoked: 1}, CreatedAt: ago(250 * day)},
	}
	alert := CertAlert{ID: "al-1", Name: "expiring-30d", Description: "Page on-call 30 days out", EventType: "expiration", AlertBefore: "30d", Enabled: true, CreatedAt: ago(100 * day)}
	alert.Channels = []CertAlertChannel{{ChannelType: "slack", Enabled: true}, {ChannelType: "pagerduty", Enabled: true}}
	alert.LastRun = &CertAlertRun{Timestamp: ago(6 * time.Hour), Status: "success"}
	cp.Alerts = []CertAlert{alert, {ID: "al-2", Name: "revocations", EventType: "revocation", Enabled: false, CreatedAt: ago(50 * day)}}
	f.Certs = map[string]*FakeCertProject{"p-pki": cp}

	f.PAM = &FakePAM{
		Folders: []PamFolder{
			{ID: "pf-db", Name: "prod-databases", Description: "Production Postgres and MySQL", AccountCount: 3, CreatedAt: ago(100 * day)},
			{ID: "pf-linux", Name: "linux-servers", Description: "Bastion + app hosts", AccountCount: 2, CreatedAt: ago(90 * day)},
			{ID: "pf-k8s", Name: "kubernetes", Description: "", AccountCount: 1, CreatedAt: ago(30 * day)},
		},
		Accounts: []PamAccount{
			{ID: "pa-1", Name: "orders-db-admin", Description: "Superuser on orders", FolderID: "pf-db", FolderName: "prod-databases", TemplateName: "postgres-admin", AccountType: "postgres", IsAccessible: true, HeartbeatStatus: "healthy", HeartbeatEnabled: true, RequiresApproval: true, RequireReason: true, RequireMFA: true, CreatedAt: ago(100 * day), UpdatedAt: ago(2 * day)},
			{ID: "pa-2", Name: "orders-db-readonly", FolderID: "pf-db", FolderName: "prod-databases", TemplateName: "postgres-ro", AccountType: "postgres", IsAccessible: true, HeartbeatStatus: "healthy", HeartbeatEnabled: true, CreatedAt: ago(100 * day), UpdatedAt: ago(10 * day)},
			{ID: "pa-3", Name: "billing-mysql-root", FolderID: "pf-db", FolderName: "prod-databases", TemplateName: "mysql-admin", AccountType: "mysql", IsAccessible: false, AccessibilityIssues: []string{"missing-gateway"}, HeartbeatStatus: "unhealthy", HeartbeatEnabled: true, RequiresApproval: true, CreatedAt: ago(60 * day), UpdatedAt: ago(1 * day)},
			{ID: "pa-4", Name: "bastion-ops", FolderID: "pf-linux", FolderName: "linux-servers", TemplateName: "ssh-ops", AccountType: "ssh", IsAccessible: true, RequireReason: true, CreatedAt: ago(90 * day), UpdatedAt: ago(5 * day)},
			{ID: "pa-5", Name: "app-01-deploy", FolderID: "pf-linux", FolderName: "linux-servers", TemplateName: "ssh-deploy", AccountType: "ssh", IsAccessible: true, IsStale: true, Warnings: []string{"stale"}, CreatedAt: ago(80 * day), UpdatedAt: ago(40 * day)},
			{ID: "pa-6", Name: "prod-cluster-admin", FolderID: "pf-k8s", FolderName: "kubernetes", TemplateName: "k8s-admin", AccountType: "kubernetes", IsAccessible: true, RequiresApproval: true, RequireMFA: true, AccessStatus: "granted", GrantExpiresAt: in(2 * time.Hour), CreatedAt: ago(30 * day), UpdatedAt: ago(3 * day)},
		},
		Sessions: []PamSession{
			{ID: "ps-1", AccountID: "pa-1", AccountName: "orders-db-admin", AccountType: "postgres", ActorName: "Brandon Moe", ActorEmail: "brandon@acme.dev", ActorIP: "10.0.4.21", Status: "active", AccessMethod: "cli", Reason: "INC-2231 fix stuck migration", FolderName: "prod-databases", StartedAt: ago(14 * time.Minute), ExpiresAt: in(46 * time.Minute), CreatedAt: ago(15 * time.Minute)},
			{ID: "ps-2", AccountID: "pa-4", AccountName: "bastion-ops", AccountType: "ssh", ActorName: "Dana Kim", ActorEmail: "dana@acme.dev", ActorIP: "10.0.7.3", Status: "ended", AccessMethod: "web", Reason: "rotate logs", FolderName: "linux-servers", StartedAt: ago(5 * time.Hour), EndedAt: ago(4*time.Hour + 38*time.Minute), ExpiresAt: ago(4 * time.Hour), CreatedAt: ago(5 * time.Hour)},
			{ID: "ps-3", AccountID: "pa-6", AccountName: "prod-cluster-admin", AccountType: "kubernetes", ActorName: "ci-deployer", ActorEmail: "", ActorIP: "34.1.2.3", Status: "ended", AccessMethod: "cli", FolderName: "kubernetes", StartedAt: ago(26 * time.Hour), EndedAt: ago(26*time.Hour - 3*time.Minute), ExpiresAt: ago(25 * time.Hour), CreatedAt: ago(26 * time.Hour)},
			{ID: "ps-4", AccountID: "pa-2", AccountName: "orders-db-readonly", AccountType: "postgres", ActorName: "Sam Ortiz", ActorEmail: "sam@acme.dev", ActorIP: "10.0.4.90", Status: "expired", AccessMethod: "cli", FolderName: "prod-databases", StartedAt: ago(50 * time.Hour), ExpiresAt: ago(49 * time.Hour), CreatedAt: ago(50 * time.Hour)},
		},
	}
}
