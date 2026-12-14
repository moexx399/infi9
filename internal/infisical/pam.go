package infisical

import (
	"context"
	"net/url"
	"strconv"
	"time"
)

// Infisical's Privileged Access Manager (PAM) lives in one project per
// organization, which the server resolves on its own for /api/v1/pam/*.
// The server creates that project on first use, so infi9 only calls these
// routes after the user opens an existing PAM project.

// PamFolder groups PAM accounts.
type PamFolder struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Description  string    `json:"description"`
	AccountCount int       `json:"accountCount"`
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

// PamAccount is a privileged account (database user, SSH login, ...).
// Credentials are never part of it; infi9 has no call that reads them.
type PamAccount struct {
	ID                  string    `json:"id"`
	Name                string    `json:"name"`
	Description         string    `json:"description"`
	FolderID            string    `json:"folderId"`
	FolderName          string    `json:"folderName"`
	TemplateName        string    `json:"templateName"`
	AccountType         string    `json:"accountType"`
	IsAccessible        bool      `json:"isAccessible"`
	AccessibilityIssues []string  `json:"accessibilityIssues"`
	IsStale             bool      `json:"isStale"`
	Warnings            []string  `json:"warnings"`
	HeartbeatStatus     string    `json:"heartbeatStatus"`
	HeartbeatEnabled    bool      `json:"heartbeatEnabled"`
	RequiresApproval    bool      `json:"requiresApproval"`
	RequireReason       bool      `json:"requireReason"`
	RequireMFA          bool      `json:"requireMfa"`
	RequireDevice       bool      `json:"requireDevicePosture"`
	AccessStatus        string    `json:"accessStatus"`
	GrantExpiresAt      time.Time `json:"grantExpiresAt"`
	CreatedAt           time.Time `json:"createdAt"`
	UpdatedAt           time.Time `json:"updatedAt"`
}

// PamSession is a recorded privileged session.
type PamSession struct {
	ID           string    `json:"id"`
	AccountID    string    `json:"accountId"`
	AccountName  string    `json:"accountName"`
	AccountType  string    `json:"accountType"`
	ActorName    string    `json:"actorName"`
	ActorEmail   string    `json:"actorEmail"`
	ActorIP      string    `json:"actorIp"`
	Status       string    `json:"status"`
	AccessMethod string    `json:"accessMethod"`
	Reason       string    `json:"reason"`
	FolderName   string    `json:"folderName"`
	ResourceName string    `json:"resourceName"`
	SelectedHost string    `json:"selectedHost"`
	GatewayName  string    `json:"gatewayName"`
	StartedAt    time.Time `json:"startedAt"`
	EndedAt      time.Time `json:"endedAt"`
	ExpiresAt    time.Time `json:"expiresAt"`
	CreatedAt    time.Time `json:"createdAt"`
}

// maxPamSessions bounds how many sessions one listing fetches.
const maxPamSessions = 2000

// ListPamFolders implements API.
func (c *Client) ListPamFolders(ctx context.Context) ([]PamFolder, error) {
	var r struct {
		Folders []PamFolder `json:"folders"`
	}
	err := c.get(ctx, "/api/v1/pam/folders", nil, &r)
	return r.Folders, err
}

// ListPamAccounts implements API. folderID may be empty for all folders.
func (c *Client) ListPamAccounts(ctx context.Context, folderID string) ([]PamAccount, error) {
	var r struct {
		Accounts []PamAccount `json:"accounts"`
	}
	q := url.Values{}
	if folderID != "" {
		q.Set("folderId", folderID)
	}
	err := c.get(ctx, "/api/v1/pam/accounts", q, &r)
	return r.Accounts, err
}

// ListPamSessions implements API, newest first as returned by the server.
func (c *Client) ListPamSessions(ctx context.Context) ([]PamSession, error) {
	var all []PamSession
	for len(all) < maxPamSessions {
		var r struct {
			Sessions   []PamSession `json:"sessions"`
			TotalCount int          `json:"totalCount"`
		}
		q := url.Values{"offset": {strconv.Itoa(len(all))}, "limit": {"100"}}
		if err := c.get(ctx, "/api/v1/pam/sessions", q, &r); err != nil {
			return nil, err
		}
		all = append(all, r.Sessions...)
		if len(r.Sessions) == 0 || len(all) >= r.TotalCount {
			break
		}
	}
	return all, nil
}
