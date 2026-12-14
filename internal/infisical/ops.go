package infisical

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// More project types.
const (
	ProjectKMS            = "kms"
	ProjectSecretScanning = "secret-scanning"
)

// ---- secrets across paths (find, environment diff) ----

// ListSecretsRecursive lists secret metadata at path and every folder below
// it (Infisical caps the depth at 20). Values are never requested.
func (c *Client) ListSecretsRecursive(ctx context.Context, projectID, env, path string) ([]Secret, error) {
	var r secretsResponse
	q := url.Values{
		"projectId":                {projectID},
		"environment":              {env},
		"secretPath":               {CleanPath(path)},
		"viewSecretValue":          {"false"},
		"expandSecretReferences":   {"false"},
		"recursive":                {"true"},
		"includeImports":           {"false"},
		"includePersonalOverrides": {"false"},
	}
	if err := c.get(ctx, "/api/v4/secrets", q, &r); err != nil {
		return nil, err
	}
	out := r.Secrets[:0]
	for _, s := range r.Secrets {
		if s.Type == "personal" {
			continue
		}
		s.fixID()
		s.Value = ""
		if s.Path == "" {
			s.Path = CleanPath(path)
		}
		out = append(out, s)
	}
	return out, nil
}

// ListSecretValues returns path+key -> value for every shared secret at
// path and below. It is only used for an explicit "compare values" action;
// callers must not keep the values after comparing them.
func (c *Client) ListSecretValues(ctx context.Context, projectID, env, path string) (map[string]string, error) {
	var r secretsResponse
	q := url.Values{
		"projectId":                {projectID},
		"environment":              {env},
		"secretPath":               {CleanPath(path)},
		"viewSecretValue":          {"true"},
		"expandSecretReferences":   {"true"},
		"recursive":                {"true"},
		"includeImports":           {"false"},
		"includePersonalOverrides": {"false"},
	}
	if err := c.get(ctx, "/api/v4/secrets", q, &r); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(r.Secrets))
	for _, s := range r.Secrets {
		if s.Type == "personal" {
			continue
		}
		p := s.Path
		if p == "" {
			p = CleanPath(path)
		}
		out[JoinPath(p, s.Key)] = s.Value
	}
	return out, nil
}

// ---- syncs ----

// Named is a {name, slug, path} reference embedded in other objects.
type Named struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
	Path string `json:"path"`
	App  string `json:"app"`
}

// SecretSync pushes secrets to an external destination.
type SecretSync struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Description       string    `json:"description"`
	Destination       string    `json:"destination"`
	IsAutoSyncEnabled bool      `json:"isAutoSyncEnabled"`
	SyncStatus        string    `json:"syncStatus"`
	LastSyncMessage   string    `json:"lastSyncMessage"`
	LastSyncedAt      time.Time `json:"lastSyncedAt"`
	Environment       *Named    `json:"environment"`
	Folder            *Named    `json:"folder"`
	Connection        *Named    `json:"connection"`
	CreatedAt         time.Time `json:"createdAt"`
}

// PkiSync pushes certificates to an external destination.
type PkiSync struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Description       string    `json:"description"`
	Destination       string    `json:"destination"`
	IsAutoSyncEnabled bool      `json:"isAutoSyncEnabled"`
	SyncStatus        string    `json:"syncStatus"`
	LastSyncMessage   string    `json:"lastSyncMessage"`
	LastSyncedAt      time.Time `json:"lastSyncedAt"`
	HealthStatus      string    `json:"lastHealthCheckStatus"`
	HealthMessage     string    `json:"lastHealthCheckMessage"`
	AppConnectionName string    `json:"appConnectionName"`
	ConnectionID      string    `json:"connectionId"`
	CreatedAt         time.Time `json:"createdAt"`
}

// ListSecretSyncs implements API.
func (c *Client) ListSecretSyncs(ctx context.Context, projectID string) ([]SecretSync, error) {
	var r struct {
		SecretSyncs []SecretSync `json:"secretSyncs"`
	}
	err := c.get(ctx, "/api/v1/secret-syncs", url.Values{"projectId": {projectID}}, &r)
	return r.SecretSyncs, err
}

// ListPkiSyncs implements API.
func (c *Client) ListPkiSyncs(ctx context.Context, projectID string) ([]PkiSync, error) {
	var r struct {
		PkiSyncs []PkiSync `json:"pkiSyncs"`
	}
	err := c.get(ctx, "/api/v1/cert-manager/syncs", url.Values{"projectId": {projectID}}, &r)
	return r.PkiSyncs, err
}

// ---- rotations, dynamic secrets ----

// SecretRotation rotates credentials on a schedule.
type SecretRotation struct {
	ID                    string    `json:"id"`
	Name                  string    `json:"name"`
	Description           string    `json:"description"`
	Type                  string    `json:"type"`
	IsAutoRotationEnabled bool      `json:"isAutoRotationEnabled"`
	RotationInterval      int       `json:"rotationInterval"` // days
	RotationStatus        string    `json:"rotationStatus"`
	LastRotationMessage   string    `json:"lastRotationMessage"`
	LastRotatedAt         time.Time `json:"lastRotatedAt"`
	NextRotationAt        time.Time `json:"nextRotationAt"`
	Environment           *Named    `json:"environment"`
	Folder                *Named    `json:"folder"`
	Connection            *Named    `json:"connection"`
}

// ListSecretRotations implements API.
func (c *Client) ListSecretRotations(ctx context.Context, projectID string) ([]SecretRotation, error) {
	var r struct {
		SecretRotations []SecretRotation `json:"secretRotations"`
	}
	err := c.get(ctx, "/api/v2/secret-rotations", url.Values{"projectId": {projectID}}, &r)
	return r.SecretRotations, err
}

// DynamicSecret issues short-lived credentials on demand.
type DynamicSecret struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Type              string    `json:"type"`
	DefaultTTL        string    `json:"defaultTTL"`
	MaxTTL            string    `json:"maxTTL"`
	Status            string    `json:"status"`
	StatusDetails     string    `json:"statusDetails"`
	RevocationFailing bool      `json:"revocationFailing"`
	CreatedAt         time.Time `json:"createdAt"`
}

// DynamicSecretLease is one issued credential. infi9 never reads the
// credential itself.
type DynamicSecretLease struct {
	ID               string    `json:"id"`
	ExternalEntityID string    `json:"externalEntityId"`
	Status           string    `json:"status"`
	StatusDetails    string    `json:"statusDetails"`
	ExpireAt         time.Time `json:"expireAt"`
	CreatedAt        time.Time `json:"createdAt"`
}

// ListDynamicSecrets implements API. Dynamic secret routes take the
// project slug, not its ID.
func (c *Client) ListDynamicSecrets(ctx context.Context, projectSlug, env, path string) ([]DynamicSecret, error) {
	var r struct {
		DynamicSecrets []DynamicSecret `json:"dynamicSecrets"`
	}
	q := url.Values{"projectSlug": {projectSlug}, "environmentSlug": {env}, "path": {CleanPath(path)}}
	err := c.get(ctx, "/api/v1/dynamic-secrets", q, &r)
	return r.DynamicSecrets, err
}

// ListDynamicSecretLeases implements API.
func (c *Client) ListDynamicSecretLeases(ctx context.Context, projectSlug, env, path, name string) ([]DynamicSecretLease, error) {
	var r struct {
		Leases []DynamicSecretLease `json:"leases"`
	}
	q := url.Values{"projectSlug": {projectSlug}, "environmentSlug": {env}, "path": {CleanPath(path)}}
	err := c.get(ctx, "/api/v1/dynamic-secrets/"+url.PathEscape(name)+"/leases", q, &r)
	return r.Leases, err
}

// ---- audit logs ----

// AuditLog is one audit event.
type AuditLog struct {
	ID          string `json:"id"`
	IPAddress   string `json:"ipAddress"`
	UserAgent   string `json:"userAgent"`
	ProjectID   string `json:"projectId"`
	ProjectName string `json:"projectName"`
	Event       struct {
		Type     string         `json:"type"`
		Class    string         `json:"class"`
		Metadata map[string]any `json:"metadata"`
	} `json:"event"`
	Actor struct {
		Type     string         `json:"type"`
		Metadata map[string]any `json:"metadata"`
	} `json:"actor"`
	CreatedAt time.Time `json:"createdAt"`
}

// AuditQuery filters audit logs. Zero fields are not sent.
type AuditQuery struct {
	ProjectID string
	Since     time.Time
	Offset    int
	Limit     int
}

// ListAuditLogs implements API, newest first.
func (c *Client) ListAuditLogs(ctx context.Context, q AuditQuery) ([]AuditLog, error) {
	v := url.Values{}
	if q.ProjectID != "" {
		v.Set("projectId", q.ProjectID)
	}
	if !q.Since.IsZero() {
		v.Set("startDate", q.Since.UTC().Format(time.RFC3339))
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 100
	}
	v.Set("limit", strconv.Itoa(limit))
	v.Set("offset", strconv.Itoa(q.Offset))
	var r struct {
		AuditLogs []AuditLog `json:"auditLogs"`
	}
	err := c.get(ctx, "/api/v1/organization/audit-logs", v, &r)
	return r.AuditLogs, err
}

// ---- access ----

// RoleRef is a role assignment on a membership.
type RoleRef struct {
	Role                   string    `json:"role"`
	CustomRoleName         string    `json:"customRoleName"`
	CustomRoleSlug         string    `json:"customRoleSlug"`
	IsTemporary            bool      `json:"isTemporary"`
	TemporaryAccessEndTime time.Time `json:"temporaryAccessEndTime"`
}

// Name is the role's display name.
func (r RoleRef) Name() string {
	if r.CustomRoleSlug != "" {
		return r.CustomRoleSlug
	}
	return r.Role
}

// Member is a user, group or machine identity with access to a project.
type Member struct {
	Kind        string // "user", "group" or "identity"
	ID          string
	Name        string
	Email       string
	AuthMethods []string
	Roles       []RoleRef
	CreatedAt   time.Time
}

// ListProjectMembers implements API: users, groups and identities.
func (c *Client) ListProjectMembers(ctx context.Context, projectID string) ([]Member, error) {
	base := "/api/v1/projects/" + url.PathEscape(projectID)
	var users struct {
		Memberships []struct {
			UserID string `json:"userId"`
			User   struct {
				Username  string `json:"username"`
				Email     string `json:"email"`
				FirstName string `json:"firstName"`
				LastName  string `json:"lastName"`
			} `json:"user"`
			Roles     []RoleRef `json:"roles"`
			CreatedAt time.Time `json:"createdAt"`
		} `json:"memberships"`
	}
	if err := c.get(ctx, base+"/memberships", nil, &users); err != nil {
		return nil, err
	}
	var out []Member
	for _, m := range users.Memberships {
		name := (m.User.FirstName + " " + m.User.LastName)
		if len(name) <= 1 {
			name = m.User.Username
		}
		out = append(out, Member{Kind: "user", ID: m.UserID, Name: name, Email: m.User.Email, Roles: m.Roles, CreatedAt: m.CreatedAt})
	}
	var idents struct {
		IdentityMemberships []struct {
			IdentityID string `json:"identityId"`
			Identity   struct {
				Name        string `json:"name"`
				AuthMethods []struct {
					Type string `json:"type"`
				} `json:"authMethods"`
			} `json:"identity"`
			Roles     []RoleRef `json:"roles"`
			CreatedAt time.Time `json:"createdAt"`
		} `json:"identityMemberships"`
		TotalCount int `json:"totalCount"`
	}
	for offset := 0; ; {
		idents.IdentityMemberships = nil
		q := url.Values{"offset": {strconv.Itoa(offset)}, "limit": {"100"}}
		if err := c.get(ctx, base+"/identity-memberships", q, &idents); err != nil {
			return out, err
		}
		for _, m := range idents.IdentityMemberships {
			var methods []string
			for _, am := range m.Identity.AuthMethods {
				methods = append(methods, am.Type)
			}
			out = append(out, Member{Kind: "identity", ID: m.IdentityID, Name: m.Identity.Name, AuthMethods: methods, Roles: m.Roles, CreatedAt: m.CreatedAt})
		}
		offset += len(idents.IdentityMemberships)
		if len(idents.IdentityMemberships) == 0 || offset >= idents.TotalCount {
			break
		}
	}
	var groups struct {
		GroupMemberships []struct {
			GroupID string `json:"groupId"`
			Group   struct {
				Name string `json:"name"`
				Slug string `json:"slug"`
			} `json:"group"`
			Roles     []RoleRef `json:"roles"`
			CreatedAt time.Time `json:"createdAt"`
		} `json:"groupMemberships"`
	}
	// Groups are an enterprise feature; tolerate their absence.
	if err := c.get(ctx, base+"/groups", nil, &groups); err == nil {
		for _, g := range groups.GroupMemberships {
			out = append(out, Member{Kind: "group", ID: g.GroupID, Name: g.Group.Name, Email: g.Group.Slug, Roles: g.Roles, CreatedAt: g.CreatedAt})
		}
	}
	return out, nil
}

// ProjectRole is a project role definition.
type ProjectRole struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Slug        string    `json:"slug"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"createdAt"`
}

// ListProjectRoles implements API.
func (c *Client) ListProjectRoles(ctx context.Context, projectID string) ([]ProjectRole, error) {
	var r struct {
		Roles []ProjectRole `json:"roles"`
	}
	err := c.get(ctx, "/api/v1/projects/"+url.PathEscape(projectID)+"/roles", nil, &r)
	return r.Roles, err
}

// OrgIdentity is a machine identity in the organization.
type OrgIdentity struct {
	ID              string
	Name            string
	Role            string
	AuthMethods     []string
	LastLoginMethod string
	LastLoginTime   time.Time
	CreatedAt       time.Time
}

// ListOrgIdentities implements API.
func (c *Client) ListOrgIdentities(ctx context.Context, orgID string) ([]OrgIdentity, error) {
	var out []OrgIdentity
	for offset := 0; ; {
		var r struct {
			IdentityMemberships []struct {
				IdentityID      string    `json:"identityId"`
				Role            string    `json:"role"`
				LastLoginMethod string    `json:"lastLoginAuthMethod"`
				LastLoginTime   time.Time `json:"lastLoginTime"`
				CreatedAt       time.Time `json:"createdAt"`
				CustomRole      *struct {
					Slug string `json:"slug"`
				} `json:"customRole"`
				Identity struct {
					Name        string `json:"name"`
					AuthMethods []struct {
						Type string `json:"type"`
					} `json:"authMethods"`
				} `json:"identity"`
			} `json:"identityMemberships"`
			TotalCount int `json:"totalCount"`
		}
		q := url.Values{"offset": {strconv.Itoa(offset)}, "limit": {"100"}}
		if err := c.get(ctx, "/api/v2/organizations/"+url.PathEscape(orgID)+"/identity-memberships", q, &r); err != nil {
			return nil, err
		}
		for _, m := range r.IdentityMemberships {
			role := m.Role
			if m.CustomRole != nil && m.CustomRole.Slug != "" {
				role = m.CustomRole.Slug
			}
			var methods []string
			for _, am := range m.Identity.AuthMethods {
				methods = append(methods, am.Type)
			}
			out = append(out, OrgIdentity{ID: m.IdentityID, Name: m.Identity.Name, Role: role, AuthMethods: methods,
				LastLoginMethod: m.LastLoginMethod, LastLoginTime: m.LastLoginTime, CreatedAt: m.CreatedAt})
		}
		offset += len(r.IdentityMemberships)
		if len(r.IdentityMemberships) == 0 || offset >= r.TotalCount {
			break
		}
	}
	return out, nil
}

// ClientSecret is a universal-auth client secret's metadata (never the
// secret itself; Infisical only returns a prefix).
type ClientSecret struct {
	ID           string    `json:"id"`
	Description  string    `json:"description"`
	Prefix       string    `json:"clientSecretPrefix"`
	NumUses      int       `json:"clientSecretNumUses"`
	NumUsesLimit int       `json:"clientSecretNumUsesLimit"`
	TTL          int       `json:"clientSecretTTL"` // seconds; 0 = never expires
	Revoked      bool      `json:"isClientSecretRevoked"`
	CreatedAt    time.Time `json:"createdAt"`
}

// ExpiresAt is when the secret stops working, or zero if it never expires.
func (s ClientSecret) ExpiresAt() time.Time {
	if s.TTL <= 0 {
		return time.Time{}
	}
	return s.CreatedAt.Add(time.Duration(s.TTL) * time.Second)
}

// ListClientSecrets implements API.
func (c *Client) ListClientSecrets(ctx context.Context, identityID string) ([]ClientSecret, error) {
	var r struct {
		ClientSecretData []ClientSecret `json:"clientSecretData"`
	}
	err := c.get(ctx, "/api/v1/auth/universal-auth/identities/"+url.PathEscape(identityID)+"/client-secrets", nil, &r)
	return r.ClientSecretData, err
}

// ---- KMS ----

// KMSKey is a key in a KMS project. Key material is never read.
type KMSKey struct {
	ID                  string    `json:"id"`
	Name                string    `json:"name"`
	Description         string    `json:"description"`
	IsDisabled          bool      `json:"isDisabled"`
	KeyUsage            string    `json:"keyUsage"`
	Algorithm           string    `json:"algorithm"`
	Version             int       `json:"version"`
	IsExportable        bool      `json:"isExportable"`
	HasDeleteProtection bool      `json:"hasDeleteProtection"`
	CreatedAt           time.Time `json:"createdAt"`
}

// ListKMSKeys implements API.
func (c *Client) ListKMSKeys(ctx context.Context, projectID string) ([]KMSKey, error) {
	var all []KMSKey
	for {
		var r struct {
			Keys       []KMSKey `json:"keys"`
			TotalCount int      `json:"totalCount"`
		}
		q := url.Values{"projectId": {projectID}, "offset": {strconv.Itoa(len(all))}, "limit": {"100"}}
		if err := c.get(ctx, "/api/v1/kms/keys", q, &r); err != nil {
			return nil, err
		}
		all = append(all, r.Keys...)
		if len(r.Keys) == 0 || len(all) >= r.TotalCount {
			break
		}
	}
	return all, nil
}

// ---- secret scanning ----

// ScanFinding is a leaked secret found in a scanned repository. The
// matched secret itself is never part of it.
type ScanFinding struct {
	ID             string    `json:"id"`
	Rule           string    `json:"rule"`
	Severity       string    `json:"severity"`
	Status         string    `json:"status"`
	DataSourceName string    `json:"dataSourceName"`
	DataSourceType string    `json:"dataSourceType"`
	ResourceName   string    `json:"resourceName"`
	TriageComment  string    `json:"triageComment"`
	LastDetectedAt time.Time `json:"lastDetectedAt"`
	CreatedAt      time.Time `json:"createdAt"`
	Details        *struct {
		File      string `json:"file"`
		StartLine int    `json:"startLine"`
		Commit    string `json:"commit"`
		Author    string `json:"author"`
		Email     string `json:"email"`
		Link      string `json:"link"`
		Message   string `json:"message"`
	} `json:"details"`
}

// ScanDataSource is a connected repository source.
type ScanDataSource struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Type           string    `json:"type"`
	IsAutoScan     bool      `json:"isAutoScanEnabled"`
	IsDisconnected bool      `json:"isDisconnected"`
	CreatedAt      time.Time `json:"createdAt"`
}

// ListScanFindings implements API. projectID is always sent: without it the
// server picks (and may create) the org's scanning project.
func (c *Client) ListScanFindings(ctx context.Context, projectID string) ([]ScanFinding, error) {
	var all []ScanFinding
	for len(all) < maxCertificates {
		var r struct {
			Findings   []ScanFinding `json:"findings"`
			TotalCount int           `json:"totalCount"`
		}
		q := url.Values{"projectId": {projectID}, "offset": {strconv.Itoa(len(all))}, "limit": {"100"}}
		if err := c.get(ctx, "/api/v2/secret-scanning/findings", q, &r); err != nil {
			return nil, err
		}
		all = append(all, r.Findings...)
		if len(r.Findings) == 0 || len(all) >= r.TotalCount {
			break
		}
	}
	return all, nil
}

// ListScanDataSources implements API.
func (c *Client) ListScanDataSources(ctx context.Context, projectID string) ([]ScanDataSource, error) {
	var r struct {
		DataSources []ScanDataSource `json:"dataSources"`
	}
	err := c.get(ctx, "/api/v2/secret-scanning/data-sources", url.Values{"projectId": {projectID}}, &r)
	return r.DataSources, err
}

// ---- PAM approvals ----

// PamAccessRequest is a request to access a PAM account.
type PamAccessRequest struct {
	ID             string    `json:"id"`
	RequesterName  string    `json:"requesterName"`
	RequesterEmail string    `json:"requesterEmail"`
	Status         string    `json:"status"`
	Justification  string    `json:"justification"`
	AccountName    string    `json:"accountName"`
	AccountType    string    `json:"accountType"`
	FolderName     string    `json:"folderName"`
	AccessType     string    `json:"accessType"`
	MaxSeconds     int       `json:"maxAccessDurationSeconds"`
	IsBreakGlass   bool      `json:"isBreakGlass"`
	ExpiresAt      time.Time `json:"expiresAt"`
	CreatedAt      time.Time `json:"createdAt"`
	RequestData    struct {
		Duration string `json:"duration"`
	} `json:"requestData"`
}

// ListPamApprovals implements API: requests waiting for the caller.
// Infisical only serves this to users, not machine identities.
func (c *Client) ListPamApprovals(ctx context.Context) ([]PamAccessRequest, error) {
	var r struct {
		Requests []PamAccessRequest `json:"requests"`
	}
	err := c.get(ctx, "/api/v1/pam/access-requests/pending-my-approval", nil, &r)
	return r.Requests, err
}

// DecidePamAccessRequest approves or rejects a PAM access request. It is
// infi9's only state-changing call; see Writer.
func (c *Client) DecidePamAccessRequest(ctx context.Context, requestID string, approve bool, comment string) error {
	action := "reject"
	if approve {
		action = "approve"
	}
	body, _ := json.Marshal(map[string]string{"comment": comment})
	tok, err := c.auth.Token(ctx, c)
	if err != nil {
		return err
	}
	// No automatic retry: a decision must never be sent twice.
	return c.do(ctx, http.MethodPost, "/api/v1/approval-policies/pam-access/requests/"+url.PathEscape(requestID)+"/"+action, nil, bytes.NewReader(body), tok, nil)
}
