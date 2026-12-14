package infisical

import (
	"context"
	"fmt"
	"time"
)

// FakeChanges holds demo change requests by project ID. Commits carry
// values; the fake strips them like the real client unless asked.
type FakeChanges struct {
	Requests map[string][]ChangeRequest
	Reviews  []string
}

func (f *Fake) changes() *FakeChanges {
	if f.Changes == nil {
		f.Changes = &FakeChanges{Requests: map[string][]ChangeRequest{}}
	}
	return f.Changes
}

// ListChangeRequests implements API. Like Infisical, machine identities are
// refused (401) unless Who.Kind is "user".
func (f *Fake) ListChangeRequests(_ context.Context, projectID, status string) ([]ChangeRequest, error) {
	if err := f.call("ListChangeRequests"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Who.Kind != "user" {
		return nil, &APIError{Method: "GET", Path: "/api/v1/secret-approval-requests", Status: 401, Message: "Unauthorized"}
	}
	var out []ChangeRequest
	for _, r := range f.changes().Requests[projectID] {
		if status != "" && r.Status != status {
			continue
		}
		lr := r
		// Lists only carry op and secretId.
		lr.Commits = nil
		for _, c := range r.Commits {
			lr.Commits = append(lr.Commits, ChangeCommit{Op: c.Op, SecretID: c.SecretID})
		}
		out = append(out, lr)
	}
	return out, nil
}

// GetChangeRequest implements API.
func (f *Fake) GetChangeRequest(_ context.Context, id string, withValues bool) (ChangeRequest, error) {
	if err := f.call("GetChangeRequest"); err != nil {
		return ChangeRequest{}, err
	}
	if withValues {
		if err := f.call("GetChangeRequestValues"); err != nil {
			return ChangeRequest{}, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, list := range f.changes().Requests {
		for _, r := range list {
			if r.ID != id {
				continue
			}
			cp := r
			cp.Commits = nil
			for _, c := range r.Commits {
				if c.Secret != nil {
					s := *c.Secret
					c.Secret = &s
				}
				if c.Base != nil {
					b := *c.Base
					c.Base = &b
				}
				cp.Commits = append(cp.Commits, c)
			}
			if withValues {
				for i := range cp.Commits {
					cm := &cp.Commits[i]
					cm.ValueHash = hashValue(cm.Value)
					if cm.Base != nil {
						cm.Base.ValueHash = hashValue(cm.Base.Value)
					}
					if cm.Secret != nil {
						cm.Secret.ValueHash = hashValue(cm.Secret.Value)
					}
				}
			} else {
				cp.stripValues()
			}
			return cp, nil
		}
	}
	return ChangeRequest{}, &APIError{Method: "GET", Path: "/fake", Status: 404, Message: "Secret approval request not found"}
}

// ReviewChangeRequest implements Writer.
func (f *Fake) ReviewChangeRequest(_ context.Context, id string, approve bool, comment string) error {
	if err := f.call("ReviewChangeRequest"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	status := "rejected"
	if approve {
		status = "approved"
	}
	for p, list := range f.changes().Requests {
		for i, r := range list {
			if r.ID == id {
				list[i].Reviewers = append(list[i].Reviewers, ChangeUser{UserID: f.Who.ID, Email: f.Who.Name, Status: status, Comment: comment, CreatedAt: time.Now()})
				f.Changes.Requests[p] = list
				f.Changes.Reviews = append(f.Changes.Reviews, fmt.Sprintf("%s %s %q", id, status, comment))
				return nil
			}
		}
	}
	return &APIError{Method: "POST", Path: "/fake", Status: 404, Message: "Secret approval request not found"}
}

// ChangeReviews returns the reviews sent so far.
func (f *Fake) ChangeReviews() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.changes().Reviews...)
}

func (f *Fake) addDemoChanges(now time.Time) {
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	day := 24 * time.Hour
	dana := ChangeUser{UserID: "u-dana", Email: "dana@acme.dev", FirstName: "Dana", LastName: "Kim"}
	sam := ChangeUser{UserID: "u-sam", Email: "sam@acme.dev", FirstName: "Sam", LastName: "Ortiz"}
	lee := ChangeUser{UserID: "u-lee", Email: "lee@acme.dev", FirstName: "Lee", LastName: "Park"}
	prodPolicy := ChangePolicy{ID: "pol-prod", Name: "prod-two-eyes", Approvals: 2, Approvers: []ChangeUser{dana, lee}, EnforcementLevel: "hard"}
	stgPolicy := ChangePolicy{ID: "pol-stg", Name: "staging-review", Approvals: 1, Approvers: []ChangeUser{dana, sam}, EnforcementLevel: "soft"}
	ver := func(id, key, val, comment string, v int) *ChangeVersion {
		return &ChangeVersion{ID: id, Key: key, Value: val, Comment: comment, Version: v}
	}
	c := f.changes()
	c.Requests["p-api"] = []ChangeRequest{
		{
			ID: "cr-101", Slug: "rotate-jwt-and-bump-pool", Status: "open", Environment: "prod", SecretPath: "/",
			CommitMessage: "Rotate JWT key after INC-2231; raise DB pool", Policy: prodPolicy, CommitterUser: &sam,
			Reviewers: []ChangeUser{{UserID: "u-lee", Email: "lee@acme.dev", FirstName: "Lee", LastName: "Park", Status: "approved", Comment: "lgtm", CreatedAt: ago(2 * time.Hour)}},
			CreatedAt: ago(5 * time.Hour), UpdatedAt: ago(2 * time.Hour),
			Commits: []ChangeCommit{
				{Op: "update", SecretID: "sec-jwt", Key: "JWT_SIGNING_KEY", Value: "prd-a7710e44c2", Comment: "HS256 key for session tokens",
					Base: ver("sv-1", "JWT_SIGNING_KEY", "prd-41e9b0c3f8", "HS256 key for session tokens", 4), Secret: ver("sec-jwt", "JWT_SIGNING_KEY", "prd-41e9b0c3f8", "HS256 key for session tokens", 4)},
				{Op: "update", SecretID: "sec-db", Key: "DATABASE_URL", Value: "postgres://app:***@db.prod.internal:5432/app?pool=40", Comment: "Primary Postgres (pgbouncer), pool 40",
					Base:   ver("sv-2", "DATABASE_URL", "postgres://app:***@db.prod.internal:5432/app", "Primary Postgres (pgbouncer)", 7),
					Secret: ver("sec-db", "DATABASE_URL", "postgres://app:***@db.prod.internal:5432/app?sslmode=require", "Primary Postgres (pgbouncer)", 8)},
				{Op: "create", Key: "OTEL_EXPORTER_OTLP_ENDPOINT", Value: "https://otel.acme.dev:4317", Comment: "Tracing"},
				{Op: "delete", SecretID: "sec-ff", Key: "LEGACY_CHECKOUT", Base: ver("sv-3", "LEGACY_CHECKOUT", "off", "", 2), Secret: ver("sec-ff", "LEGACY_CHECKOUT", "off", "", 2)},
				{Op: "update", SecretID: "sec-log", Key: "LOG_LEVEL", Value: "info", Comment: "Default log level", Tags: []Tag{{Slug: "observability", Name: "observability"}},
					Base: ver("sv-4", "LOG_LEVEL", "info", "", 3), Secret: ver("sec-log", "LOG_LEVEL", "info", "", 3)},
			},
		},
		{
			ID: "cr-102", Slug: "staging-flags", Status: "open", Environment: "staging", SecretPath: "/backend",
			CommitMessage: "Enable new checkout in staging", Policy: stgPolicy, CommitterUser: &dana, CreatedAt: ago(1 * day), UpdatedAt: ago(1 * day),
			Commits: []ChangeCommit{{Op: "update", SecretID: "sec-fflags", Key: "FEATURE_FLAGS", Value: "beta-checkout,new-checkout",
				Base: ver("sv-5", "FEATURE_FLAGS", "beta-checkout", "Comma separated", 5), Secret: ver("sec-fflags", "FEATURE_FLAGS", "beta-checkout", "Comma separated", 5)}},
		},
		{
			ID: "cr-090", Slug: "sentry-dsn", Status: "close", HasMerged: true, Environment: "prod", SecretPath: "/",
			CommitMessage: "Move to new Sentry project", Policy: prodPolicy, CommitterUser: &lee,
			Reviewers: []ChangeUser{{UserID: "u-dana", FirstName: "Dana", LastName: "Kim", Status: "approved"}, {UserID: "u-sam", FirstName: "Sam", LastName: "Ortiz", Status: "approved"}},
			CreatedAt: ago(9 * day), UpdatedAt: ago(8 * day),
			Commits: []ChangeCommit{{Op: "update", SecretID: "sec-sentry", Key: "SENTRY_DSN", Value: "https://abc@o1.ingest.sentry.io/1",
				Base: ver("sv-6", "SENTRY_DSN", "https://old@o1.ingest.sentry.io/9", "", 1), Secret: ver("sec-sentry", "SENTRY_DSN", "https://abc@o1.ingest.sentry.io/1", "", 2)}},
		},
	}
	c.Requests["p-bill"] = []ChangeRequest{{
		ID: "cr-201", Slug: "stripe-webhook", Status: "open", Environment: "prod", SecretPath: "/",
		CommitMessage: "New webhook secret", Policy: prodPolicy, CommitterUser: &lee, CreatedAt: ago(3 * time.Hour), UpdatedAt: ago(3 * time.Hour),
		Reviewers: []ChangeUser{{UserID: "u-dana", FirstName: "Dana", LastName: "Kim", Status: "rejected", Comment: "use the rotation instead"}},
		Commits:   []ChangeCommit{{Op: "create", Key: "STRIPE_WEBHOOK_SECRET", Value: "whsec_***"}},
	}}
}
