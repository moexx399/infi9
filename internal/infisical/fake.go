package infisical

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Fake is an in-memory API used by demo mode and tests.
type Fake struct {
	mu       sync.Mutex
	HostURL  string
	Who      Identity
	Projects []Project
	// Tree maps projectID -> env slug -> path -> node.
	Tree map[string]map[string]map[string]*FakeNode
	Tags map[string][]Tag
	// Certs maps projectID -> Certificate Manager data.
	Certs map[string]*FakeCertProject
	// PAM is the organization's PAM data; nil means no access.
	PAM *FakePAM
	// Ops holds syncs, rotations, audit logs, access, KMS and scanning data.
	Ops *FakeOps
	// Changes holds secret change requests.
	Changes *FakeChanges
	// Err, when set, is returned by every call (for error-path tests).
	Err error
	// Fail returns an error from one method only (by name).
	Fail map[string]error
	// Calls counts calls per method name.
	Calls map[string]int
}

// FakeNode is one folder in the fake tree.
type FakeNode struct {
	Folders []Folder
	Secrets []Secret
	Imports []Import
}

func (f *Fake) call(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Calls == nil {
		f.Calls = map[string]int{}
	}
	f.Calls[name]++
	if err := f.Fail[name]; err != nil {
		return err
	}
	return f.Err
}

// CallCount returns how many times a method was called.
func (f *Fake) CallCount(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Calls[name]
}

func (f *Fake) node(projectID, env, path string) (*FakeNode, error) {
	envs, ok := f.Tree[projectID]
	if !ok {
		return nil, &APIError{Method: "GET", Path: "/fake", Status: 404, Message: "project not found"}
	}
	paths, ok := envs[env]
	if !ok {
		return nil, &APIError{Method: "GET", Path: "/fake", Status: 404, Message: fmt.Sprintf("environment %q not found", env)}
	}
	n, ok := paths[CleanPath(path)]
	if !ok {
		return nil, &APIError{Method: "GET", Path: "/fake", Status: 404, Message: fmt.Sprintf("folder %q not found", path)}
	}
	return n, nil
}

// Host implements API.
func (f *Fake) Host() string {
	if f.HostURL == "" {
		return "https://demo.infisical.local"
	}
	return f.HostURL
}

// Latency implements API.
func (f *Fake) Latency() time.Duration { return 42 * time.Millisecond }

// Whoami implements API.
func (f *Fake) Whoami(context.Context) (Identity, error) {
	return f.Who, f.call("Whoami")
}

// ListProjects implements API.
func (f *Fake) ListProjects(context.Context) ([]Project, error) {
	if err := f.call("ListProjects"); err != nil {
		return nil, err
	}
	return append([]Project(nil), f.Projects...), nil
}

// GetProject implements API.
func (f *Fake) GetProject(_ context.Context, id string) (Project, error) {
	if err := f.call("GetProject"); err != nil {
		return Project{}, err
	}
	for _, p := range f.Projects {
		if p.ID == id {
			return p, nil
		}
	}
	return Project{}, &APIError{Method: "GET", Path: "/fake", Status: 404, Message: "project not found"}
}

// ListFolders implements API.
func (f *Fake) ListFolders(_ context.Context, projectID, env, path string) ([]Folder, error) {
	if err := f.call("ListFolders"); err != nil {
		return nil, err
	}
	n, err := f.node(projectID, env, path)
	if err != nil {
		return nil, err
	}
	return append([]Folder(nil), n.Folders...), nil
}

// ListSecrets implements API.
func (f *Fake) ListSecrets(_ context.Context, projectID, env, path string) ([]Secret, error) {
	if err := f.call("ListSecrets"); err != nil {
		return nil, err
	}
	n, err := f.node(projectID, env, path)
	if err != nil {
		return nil, err
	}
	out := make([]Secret, len(n.Secrets))
	for i, s := range n.Secrets {
		s.Value = ""
		out[i] = s
	}
	return out, nil
}

// GetSecret implements API.
func (f *Fake) GetSecret(_ context.Context, projectID, env, path, name string) (Secret, error) {
	if err := f.call("GetSecret"); err != nil {
		return Secret{}, err
	}
	n, err := f.node(projectID, env, path)
	if err != nil {
		return Secret{}, err
	}
	for _, s := range n.Secrets {
		if s.Key == name {
			return s, nil
		}
	}
	return Secret{}, &APIError{Method: "GET", Path: "/fake", Status: 404, Message: fmt.Sprintf("Secret with name '%s' not found", name)}
}

// ListImports implements API.
func (f *Fake) ListImports(_ context.Context, projectID, env, path string) ([]Import, error) {
	if err := f.call("ListImports"); err != nil {
		return nil, err
	}
	n, err := f.node(projectID, env, path)
	if err != nil {
		return nil, err
	}
	return append([]Import(nil), n.Imports...), nil
}

// ListTags implements API.
func (f *Fake) ListTags(_ context.Context, projectID string) ([]Tag, error) {
	if err := f.call("ListTags"); err != nil {
		return nil, err
	}
	return append([]Tag(nil), f.Tags[projectID]...), nil
}

// NewDemo returns a Fake populated with realistic sample data.
func NewDemo() *Fake {
	now := time.Now()
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	day := 24 * time.Hour
	envs := []Environment{{ID: "env-dev", Name: "Development", Slug: "dev"}, {ID: "env-stg", Name: "Staging", Slug: "staging"}, {ID: "env-prd", Name: "Production", Slug: "prod"}}
	tags := []Tag{
		{ID: "tag-db", Slug: "database", Name: "database", Color: "#3b82f6", CreatedAt: ago(90 * day)},
		{ID: "tag-pay", Slug: "payments", Name: "payments", Color: "#f59e0b", CreatedAt: ago(60 * day)},
		{ID: "tag-rot", Slug: "rotated", Name: "rotated", Color: "#10b981", CreatedAt: ago(30 * day)},
	}
	f := &Fake{
		HostURL: "https://demo.infisical.local",
		Who:     Identity{Kind: "identity", ID: "6f1c2a9e", Name: "infi9-reader", OrgID: "org-1", OrgName: "Acme Corp", OrgSlug: "acme"},
		Projects: []Project{
			{ID: "p-api", Name: "api-gateway", Slug: "api-gateway", Description: "Public API edge", Type: "secret-manager", CreatedAt: ago(400 * day), UpdatedAt: ago(2 * day), Environments: envs},
			{ID: "p-bill", Name: "billing", Slug: "billing", Description: "Stripe + invoicing", Type: "secret-manager", CreatedAt: ago(200 * day), UpdatedAt: ago(5 * time.Hour), Environments: envs},
			{ID: "p-web", Name: "web-frontend", Slug: "web-frontend", Description: "Next.js storefront", Type: "secret-manager", CreatedAt: ago(320 * day), UpdatedAt: ago(14 * day), Environments: envs[:2]},
			{ID: "p-data", Name: "data-pipeline", Slug: "data-pipeline", Description: "Airflow + dbt", Type: "secret-manager", CreatedAt: ago(90 * day), UpdatedAt: ago(40 * time.Minute), Environments: envs},
		},
		Tree: map[string]map[string]map[string]*FakeNode{},
		Tags: map[string][]Tag{},
	}
	values := map[string]map[string]string{
		"dev":     {"DATABASE_URL": "postgres://app:devpass@localhost:5432/app", "REDIS_URL": "redis://localhost:6379/0", "STRIPE_SECRET_KEY": "sk_test_51Hx9dev", "JWT_SIGNING_KEY": "dev-signing-key", "LOG_LEVEL": "debug", "SENTRY_DSN": "https://abc@o1.ingest.sentry.io/1", "FEATURE_FLAGS": "beta-checkout,new-nav"},
		"staging": {"DATABASE_URL": "postgres://app:Stg-9f3k@db.staging.internal:5432/app", "REDIS_URL": "redis://cache.staging.internal:6379/0", "STRIPE_SECRET_KEY": "sk_test_51Hx9stg", "JWT_SIGNING_KEY": "stg-8d0c1a77e2", "LOG_LEVEL": "info", "SENTRY_DSN": "https://abc@o1.ingest.sentry.io/1", "FEATURE_FLAGS": "beta-checkout"},
		"prod":    {"DATABASE_URL": "postgres://app:Pr0d-x7Qm2@db.prod.internal:5432/app", "REDIS_URL": "redis://cache.prod.internal:6379/0", "STRIPE_SECRET_KEY": "sk_live_51Hx9prod", "JWT_SIGNING_KEY": "prd-41e9b0c3f8", "LOG_LEVEL": "info", "SENTRY_DSN": "https://abc@o1.ingest.sentry.io/1"},
	}
	comments := map[string]string{"DATABASE_URL": "Primary Postgres (pgbouncer)", "STRIPE_SECRET_KEY": "Rotate quarterly", "JWT_SIGNING_KEY": "HS256 key for session tokens", "FEATURE_FLAGS": "Comma separated"}
	secTags := map[string][]Tag{"DATABASE_URL": {tags[0]}, "REDIS_URL": {tags[0]}, "STRIPE_SECRET_KEY": {tags[1], tags[2]}, "JWT_SIGNING_KEY": {tags[2]}}
	for _, p := range f.Projects {
		f.Tags[p.ID] = tags
		f.Tree[p.ID] = map[string]map[string]*FakeNode{}
		for ei, e := range p.Environments {
			var secrets []Secret
			keys := make([]string, 0, len(values[e.Slug]))
			for k := range values[e.Slug] {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for i, k := range keys {
				secrets = append(secrets, Secret{
					ID: fmt.Sprintf("%s-%s-%d", p.ID, e.Slug, i), Key: k, Value: values[e.Slug][k],
					Comment: comments[k], Version: 1 + (i*3+ei)%7, Type: "shared", Environment: e.Slug, Path: "/",
					Tags: secTags[k], CreatedAt: ago(time.Duration(100+i) * day), UpdatedAt: ago(time.Duration(i*5+ei+1) * time.Hour),
					Actor:    &Actor{ActorType: "user", Name: "brandon@acme.dev"},
					Metadata: []Metadata{{Key: "owner", Value: "platform-team"}},
				})
			}
			root := &FakeNode{
				Folders: []Folder{{ID: "f-backend", Name: "backend", UpdatedAt: ago(3 * day)}, {ID: "f-workers", Name: "workers", UpdatedAt: ago(9 * day)}},
				Secrets: secrets,
			}
			backend := &FakeNode{
				Folders: []Folder{{ID: "f-oauth", Name: "oauth", UpdatedAt: ago(20 * day)}},
				Secrets: []Secret{
					{ID: p.ID + e.Slug + "-b1", Key: "SMTP_PASSWORD", Value: "smtp-" + e.Slug + "-pw", Version: 2, Type: "shared", Environment: e.Slug, Path: "/backend", UpdatedAt: ago(30 * time.Hour)},
					{ID: p.ID + e.Slug + "-b2", Key: "S3_ACCESS_KEY_ID", Value: "AKIA" + strings.ToUpper(e.Slug) + "EXAMPLE", Version: 4, Type: "shared", Environment: e.Slug, Path: "/backend", UpdatedAt: ago(50 * time.Hour)},
					{ID: p.ID + e.Slug + "-b3", Key: "S3_SECRET_ACCESS_KEY", Value: "wJalrXUtnFEMI/K7MDENG/" + e.Slug, Version: 4, Type: "shared", Environment: e.Slug, Path: "/backend", UpdatedAt: ago(50 * time.Hour), IsRotated: true},
				},
				Imports: []Import{{ID: "imp-1", ImportPath: "/", Position: 1, ImportEnv: e, CreatedAt: ago(40 * day)}},
			}
			oauth := &FakeNode{Secrets: []Secret{
				{ID: p.ID + e.Slug + "-o1", Key: "GITHUB_CLIENT_ID", Value: "Iv1.8a61f9b3a7aba766", Version: 1, Type: "shared", Environment: e.Slug, Path: "/backend/oauth", UpdatedAt: ago(20 * day)},
				{ID: p.ID + e.Slug + "-o2", Key: "GITHUB_CLIENT_SECRET", Value: "ghcs_" + e.Slug + "_1a2b3c", Version: 3, Type: "shared", Environment: e.Slug, Path: "/backend/oauth", UpdatedAt: ago(20 * day)},
			}}
			workers := &FakeNode{Secrets: []Secret{
				{ID: p.ID + e.Slug + "-w1", Key: "QUEUE_URL", Value: "amqp://mq." + e.Slug + ".internal", Version: 1, Type: "shared", Environment: e.Slug, Path: "/workers", UpdatedAt: ago(9 * day)},
			}}
			f.Tree[p.ID][e.Slug] = map[string]*FakeNode{"/": root, "/backend": backend, "/backend/oauth": oauth, "/workers": workers}
		}
	}
	f.addDemoCertsAndPAM(now)
	f.addDemoOps(now)
	f.addDemoChanges(now)
	return f
}
