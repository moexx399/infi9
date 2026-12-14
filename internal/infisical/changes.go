package infisical

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ChangeUser is a committer, approver or reviewer.
type ChangeUser struct {
	UserID    string    `json:"userId"`
	Email     string    `json:"email"`
	Username  string    `json:"username"`
	FirstName string    `json:"firstName"`
	LastName  string    `json:"lastName"`
	Status    string    `json:"status"`  // reviewers: approved / rejected
	Comment   string    `json:"comment"` // reviewers
	CreatedAt time.Time `json:"createdAt"`
}

// Display is the best human name.
func (u ChangeUser) Display() string {
	if n := strings.TrimSpace(u.FirstName + " " + u.LastName); n != "" {
		return n
	}
	if u.Email != "" {
		return u.Email
	}
	if u.Username != "" {
		return u.Username
	}
	return u.UserID
}

// ChangePolicy is the approval policy guarding a change request.
type ChangePolicy struct {
	ID                   string       `json:"id"`
	Name                 string       `json:"name"`
	Approvals            int          `json:"approvals"` // required approvals
	Approvers            []ChangeUser `json:"approvers"`
	EnforcementLevel     string       `json:"enforcementLevel"`
	AllowedSelfApprovals bool         `json:"allowedSelfApprovals"`
}

// ChangeRequest is a proposed set of secret changes awaiting approval
// ("secret approval request" in the API).
type ChangeRequest struct {
	ID                string       `json:"id"`
	Slug              string       `json:"slug"`
	Status            string       `json:"status"` // open / close
	HasMerged         bool         `json:"hasMerged"`
	Environment       string       `json:"environment"`
	SecretPath        string       `json:"secretPath"`
	CommitMessage     string       `json:"commitMessage"`
	BypassReason      string       `json:"bypassReason"`
	Policy            ChangePolicy `json:"policy"`
	CommitterUser     *ChangeUser  `json:"committerUser"`
	CommitterIdentity *struct {
		IdentityID string `json:"identityId"`
		Name       string `json:"name"`
	} `json:"committerIdentity"`
	Reviewers []ChangeUser `json:"reviewers"`
	// Commits only carries op/secretId in lists; use GetChangeRequest.
	Commits   []ChangeCommit `json:"commits"`
	CreatedAt time.Time      `json:"createdAt"`
	UpdatedAt time.Time      `json:"updatedAt"`
}

// Committer is who proposed the change.
func (r ChangeRequest) Committer() string {
	if r.CommitterUser != nil {
		return r.CommitterUser.Display()
	}
	if r.CommitterIdentity != nil {
		return r.CommitterIdentity.Name
	}
	return "-"
}

// Approvals counts approving reviews.
func (r ChangeRequest) Approvals() (approved, rejected int) {
	for _, rv := range r.Reviewers {
		switch rv.Status {
		case "approved":
			approved++
		case "rejected":
			rejected++
		}
	}
	return
}

// State is open, merged or closed.
func (r ChangeRequest) State() string {
	switch {
	case r.HasMerged:
		return "merged"
	case r.Status == "close":
		return "closed"
	}
	return "open"
}

// ChangeVersion is the secret before the change or as it is live now.
// Value is replaced by ValueHash before it leaves the client unless the
// caller asked for values.
type ChangeVersion struct {
	ID          string `json:"id"`
	Version     int    `json:"version"`
	Key         string `json:"secretKey"`
	Value       string `json:"secretValue"`
	ValueHidden bool   `json:"secretValueHidden"`
	Comment     string `json:"secretComment"`
	Tags        []Tag  `json:"tags"`
	ValueHash   string `json:"-"`
}

// ChangeCommit is one proposed operation.
type ChangeCommit struct {
	Op          string         `json:"op"` // create / update / delete
	SecretID    string         `json:"secretId"`
	Key         string         `json:"secretKey"`
	Value       string         `json:"secretValue"`
	ValueHidden bool           `json:"secretValueHidden"`
	Comment     string         `json:"secretComment"`
	Tags        []Tag          `json:"tags"`
	Rotated     bool           `json:"isRotatedSecret"`
	Secret      *ChangeVersion `json:"secret"`        // live now
	Base        *ChangeVersion `json:"secretVersion"` // when the change was proposed
	ValueHash   string         `json:"-"`
}

// Stale reports whether the live secret changed after the request was made.
func (c ChangeCommit) Stale() bool {
	return c.Secret != nil && c.Base != nil && c.Secret.Version != c.Base.Version
}

// ValueChanged reports whether the proposed value differs from the base.
// It works on hashes, so it also works after values were stripped.
func (c ChangeCommit) ValueChanged() bool {
	if c.Op != "update" || c.Base == nil {
		return c.Op == "create"
	}
	if c.ValueHidden || c.Base.ValueHidden {
		return false // unknown; the caller cannot see values
	}
	return c.ValueHash != c.Base.ValueHash
}

func hashValue(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// stripValues hashes and drops every value in the request.
func (r *ChangeRequest) stripValues() {
	strip := func(v *ChangeVersion) {
		if v != nil {
			v.ValueHash, v.Value = hashValue(v.Value), ""
		}
	}
	for i := range r.Commits {
		c := &r.Commits[i]
		c.ValueHash, c.Value = hashValue(c.Value), ""
		strip(c.Secret)
		strip(c.Base)
	}
}

// ListChangeRequests implements API. status is "open", "close" or "" (all).
// Infisical only allows user logins here.
func (c *Client) ListChangeRequests(ctx context.Context, projectID, status string) ([]ChangeRequest, error) {
	const page = 100
	var all []ChangeRequest
	for offset := 0; ; offset += page {
		q := url.Values{"projectId": {projectID}, "limit": {strconv.Itoa(page)}, "offset": {strconv.Itoa(offset)}}
		if status != "" {
			q.Set("status", status)
		}
		var r struct {
			Approvals  []ChangeRequest `json:"approvals"`
			TotalCount int             `json:"totalCount"`
		}
		if err := c.get(ctx, "/api/v1/secret-approval-requests", q, &r); err != nil {
			return all, err
		}
		all = append(all, r.Approvals...)
		if len(r.Approvals) < page || len(all) >= r.TotalCount {
			return all, nil
		}
	}
}

// GetChangeRequest implements API. The server always sends values; unless
// withValues is set they are hashed and discarded here, before returning.
func (c *Client) GetChangeRequest(ctx context.Context, id string, withValues bool) (ChangeRequest, error) {
	var r struct {
		Approval ChangeRequest `json:"approval"`
	}
	err := c.get(ctx, "/api/v1/secret-approval-requests/"+url.PathEscape(id), nil, &r)
	if !withValues {
		r.Approval.stripValues()
	} else {
		for i := range r.Approval.Commits {
			cm := &r.Approval.Commits[i]
			cm.ValueHash = hashValue(cm.Value)
			if cm.Base != nil {
				cm.Base.ValueHash = hashValue(cm.Base.Value)
			}
			if cm.Secret != nil {
				cm.Secret.ValueHash = hashValue(cm.Secret.Value)
			}
		}
	}
	return r.Approval, err
}

// ReviewChangeRequest approves or rejects a change request (it never
// merges). Part of Writer; never retried.
func (c *Client) ReviewChangeRequest(ctx context.Context, id string, approve bool, comment string) error {
	status := "rejected"
	if approve {
		status = "approved"
	}
	body := map[string]string{"status": status}
	if comment != "" {
		body["comment"] = comment
	}
	b, _ := json.Marshal(body)
	tok, err := c.auth.Token(ctx, c)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, "/api/v1/secret-approval-requests/"+url.PathEscape(id)+"/review", nil, bytes.NewReader(b), tok, nil)
}
