// Package infisical is a small, read-only client for the Infisical REST API.
//
// It implements the GET endpoints infi9 needs, plus the certificate search
// endpoint (a POST that only reads). The one state-changing call, approving
// or rejecting a PAM access request, sits behind the separate Writer
// interface. Nothing creates, updates or deletes secrets, certificates or
// accounts, and nothing reads private keys, PAM credentials or dynamic
// secret lease credentials.
package infisical

import (
	"context"
	"time"
)

// API is the read-only surface the TUI uses. The HTTP client implements it,
// and so does Fake, which backs demo mode and tests.
type API interface {
	// Whoami describes the authenticated actor. It is best effort: fields the
	// server does not expose are left empty.
	Whoami(ctx context.Context) (Identity, error)
	ListProjects(ctx context.Context) ([]Project, error)
	GetProject(ctx context.Context, projectID string) (Project, error)
	ListFolders(ctx context.Context, projectID, env, path string) ([]Folder, error)
	// ListSecrets lists secret metadata at a path. Values are never requested:
	// Secret.Value is always empty. Use GetSecret to read a value.
	ListSecrets(ctx context.Context, projectID, env, path string) ([]Secret, error)
	// GetSecret reads one shared secret, including its value.
	GetSecret(ctx context.Context, projectID, env, path, name string) (Secret, error)
	ListImports(ctx context.Context, projectID, env, path string) ([]Import, error)
	ListTags(ctx context.Context, projectID string) ([]Tag, error)

	// Certificate Manager projects.
	ListCertificates(ctx context.Context, projectID string) ([]Certificate, error)
	GetCertificate(ctx context.Context, projectID, id string) (Certificate, error)
	GetCertificatePEM(ctx context.Context, projectID, id string) (CertificatePEM, error)
	ListCAs(ctx context.Context, projectID string) ([]CA, error)
	ListCertProfiles(ctx context.Context, projectID, applicationID string) ([]CertProfile, error)
	ListCertApplications(ctx context.Context, projectID string) ([]CertApplication, error)
	ListCertAlerts(ctx context.Context, projectID string) ([]CertAlert, error)

	// Privileged Access Manager. The server scopes these to the org's PAM
	// project; only call them once the user has opened that project.
	ListPamFolders(ctx context.Context) ([]PamFolder, error)
	ListPamAccounts(ctx context.Context, folderID string) ([]PamAccount, error)
	ListPamSessions(ctx context.Context) ([]PamSession, error)
	// ListPamApprovals lists access requests waiting for the caller
	// (user logins only).
	ListPamApprovals(ctx context.Context) ([]PamAccessRequest, error)

	// Secrets across folders (find, environment diff).
	ListSecretsRecursive(ctx context.Context, projectID, env, path string) ([]Secret, error)
	// ListSecretValues returns path/key -> value at path and below. Only
	// for explicit compare actions; do not keep the result.
	ListSecretValues(ctx context.Context, projectID, env, path string) (map[string]string, error)

	// Operations.
	ListSecretSyncs(ctx context.Context, projectID string) ([]SecretSync, error)
	ListPkiSyncs(ctx context.Context, projectID string) ([]PkiSync, error)
	ListSecretRotations(ctx context.Context, projectID string) ([]SecretRotation, error)
	ListDynamicSecrets(ctx context.Context, projectSlug, env, path string) ([]DynamicSecret, error)
	ListDynamicSecretLeases(ctx context.Context, projectSlug, env, path, name string) ([]DynamicSecretLease, error)
	ListAuditLogs(ctx context.Context, q AuditQuery) ([]AuditLog, error)

	// Access.
	ListProjectMembers(ctx context.Context, projectID string) ([]Member, error)
	ListProjectRoles(ctx context.Context, projectID string) ([]ProjectRole, error)
	ListOrgIdentities(ctx context.Context, orgID string) ([]OrgIdentity, error)
	ListClientSecrets(ctx context.Context, identityID string) ([]ClientSecret, error)

	// Secret change requests (approval workflows).
	ListChangeRequests(ctx context.Context, projectID, status string) ([]ChangeRequest, error)
	GetChangeRequest(ctx context.Context, id string, withValues bool) (ChangeRequest, error)

	// Networking and credentials (organization-wide).
	ListGateways(ctx context.Context) ([]Gateway, error)
	ListRelays(ctx context.Context) ([]Relay, error)
	ListAppConnections(ctx context.Context) ([]AppConnection, error)

	// KMS and secret scanning projects.
	ListKMSKeys(ctx context.Context, projectID string) ([]KMSKey, error)
	ListScanFindings(ctx context.Context, projectID string) ([]ScanFinding, error)
	ListScanDataSources(ctx context.Context, projectID string) ([]ScanDataSource, error)
	// Host is the base URL of the Infisical instance, without /api.
	Host() string
	// Latency is the duration of the most recent API request.
	Latency() time.Duration
}

// Writer holds infi9's only state-changing call. It is a separate
// interface so read-only contexts can be handed an API without it.
type Writer interface {
	// DecidePamAccessRequest approves or rejects a PAM access request.
	DecidePamAccessRequest(ctx context.Context, requestID string, approve bool, comment string) error
	// ReviewChangeRequest approves or rejects a secret change request. It
	// never merges: applying the change stays in the web app.
	ReviewChangeRequest(ctx context.Context, id string, approve bool, comment string) error
}

// Identity is who the client is authenticated as.
type Identity struct {
	Kind    string // "user", "identity" or "" when unknown
	ID      string
	Name    string // email for users, when known
	OrgID   string
	OrgName string
	OrgSlug string
}

// Environment is a project environment such as dev or prod.
type Environment struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
}

// Project is an Infisical project (formerly "workspace").
type Project struct {
	ID           string        `json:"id"`
	LegacyID     string        `json:"_id"`
	Name         string        `json:"name"`
	Slug         string        `json:"slug"`
	Description  string        `json:"description"`
	Type         string        `json:"type"`
	OrgID        string        `json:"orgId"`
	CreatedAt    time.Time     `json:"createdAt"`
	UpdatedAt    time.Time     `json:"updatedAt"`
	Environments []Environment `json:"environments"`
}

// Folder is a secret folder below a path.
type Folder struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// Tag is a project secret tag.
type Tag struct {
	ID        string    `json:"id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	Color     string    `json:"color"`
	CreatedAt time.Time `json:"createdAt"`
}

// Metadata is a key/value pair attached to a secret.
type Metadata struct {
	Key         string `json:"key"`
	Value       string `json:"value"`
	IsEncrypted bool   `json:"isEncrypted"`
}

// Actor is whoever last changed a secret.
type Actor struct {
	ActorID   string `json:"actorId"`
	ActorType string `json:"actorType"`
	Name      string `json:"name"`
}

// Secret is a shared secret. Value is only set by GetSecret.
type Secret struct {
	ID                    string     `json:"id"`
	LegacyID              string     `json:"_id"`
	Key                   string     `json:"secretKey"`
	Value                 string     `json:"secretValue"`
	Comment               string     `json:"secretComment"`
	Version               int        `json:"version"`
	Type                  string     `json:"type"`
	Environment           string     `json:"environment"`
	Path                  string     `json:"secretPath"`
	Tags                  []Tag      `json:"tags"`
	Metadata              []Metadata `json:"secretMetadata"`
	ReminderNote          string     `json:"secretReminderNote"`
	ReminderRepeatDays    int        `json:"secretReminderRepeatDays"`
	SkipMultilineEncoding bool       `json:"skipMultilineEncoding"`
	IsRotated             bool       `json:"isRotatedSecret"`
	ValueHidden           bool       `json:"secretValueHidden"`
	CreatedAt             time.Time  `json:"createdAt"`
	UpdatedAt             time.Time  `json:"updatedAt"`
	Actor                 *Actor     `json:"actor"`
}

// Import is a secret import attached to a folder.
type Import struct {
	ID                string      `json:"id"`
	ImportPath        string      `json:"importPath"`
	Position          int         `json:"position"`
	IsReplication     bool        `json:"isReplication"`
	ReplicationStatus string      `json:"replicationStatus"`
	ImportEnv         Environment `json:"importEnv"`
	SourceProjectName string      `json:"sourceProjectName"`
	CreatedAt         time.Time   `json:"createdAt"`
}
