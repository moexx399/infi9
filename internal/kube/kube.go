// Package kube reads the Infisical Kubernetes operator's custom resources
// through kubectl, so every kubeconfig auth method (EKS, GKE, OIDC, exec
// plugins) works without extra code. It only ever runs `kubectl get` on
// secrets.infisical.com resources: it never reads Kubernetes Secrets or
// ConfigMaps, so no secret value passes through infi9.
package kube

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Group is the operator's API group.
const Group = "secrets.infisical.com"

// Kind describes one operator CRD.
type Kind struct {
	Kind       string // e.g. InfisicalStaticSecret
	Plural     string // e.g. infisicalstaticsecrets
	Version    string // v1beta1 or v1alpha1
	Role       string // sync, push, lease, auth, connection
	Deprecated string // replacement kind for deprecated CRDs
	Short      string // label in tables
}

// Kinds lists every supported operator CRD, newest first.
var Kinds = []Kind{
	{Kind: "InfisicalStaticSecret", Plural: "infisicalstaticsecrets", Version: "v1beta1", Role: "sync", Short: "StaticSecret"},
	{Kind: "InfisicalStaticSecretPush", Plural: "infisicalstaticsecretpushes", Version: "v1beta1", Role: "push", Short: "StaticSecretPush"},
	{Kind: "InfisicalDynamicSecretLease", Plural: "infisicaldynamicsecretleases", Version: "v1beta1", Role: "lease", Short: "DynamicSecretLease"},
	{Kind: "InfisicalAuth", Plural: "infisicalauths", Version: "v1beta1", Role: "auth", Short: "Auth"},
	{Kind: "InfisicalConnection", Plural: "infisicalconnections", Version: "v1beta1", Role: "connection", Short: "Connection"},
	{Kind: "InfisicalSecret", Plural: "infisicalsecrets", Version: "v1alpha1", Role: "sync", Deprecated: "InfisicalStaticSecret", Short: "Secret v1alpha1"},
	{Kind: "InfisicalPushSecret", Plural: "infisicalpushsecrets", Version: "v1alpha1", Role: "push", Deprecated: "InfisicalStaticSecretPush", Short: "PushSecret v1alpha1"},
	{Kind: "InfisicalDynamicSecret", Plural: "infisicaldynamicsecrets", Version: "v1alpha1", Role: "lease", Deprecated: "InfisicalDynamicSecretLease", Short: "DynamicSecret v1alpha1"},
}

// KindByName finds a Kind.
func KindByName(name string) (Kind, bool) {
	for _, k := range Kinds {
		if strings.EqualFold(k.Kind, name) || strings.EqualFold(k.Plural, name) {
			return k, true
		}
	}
	return Kind{}, false
}

// ErrNotInstalled means the CRD does not exist in the cluster.
var ErrNotInstalled = errors.New("CRD not installed")

// Lister fetches the raw `kubectl get -o json` list for a resource.
type Lister interface {
	List(ctx context.Context, k Kind) ([]byte, error)
	// Context is the kubeconfig context in use ("" = kubectl's current).
	Context() string
}

// Kubectl runs the kubectl binary.
type Kubectl struct {
	Path      string // default "kubectl"
	KubeCtx   string // --context
	Namespace string // "" = all namespaces
	// Run executes the command; nil uses os/exec. Tests substitute it.
	Run func(ctx context.Context, name string, args ...string) ([]byte, []byte, error)
}

// Context implements Lister.
func (k *Kubectl) Context() string { return k.KubeCtx }

// Args returns the kubectl arguments used for a kind (exported for tests
// and for the help text: always a read-only `get`).
func (k *Kubectl) Args(kind Kind) []string {
	args := []string{}
	if k.KubeCtx != "" {
		args = append(args, "--context", k.KubeCtx)
	}
	args = append(args, "get", kind.Plural+"."+kind.Version+"."+Group, "-o", "json", "--request-timeout=20s")
	if k.Namespace != "" {
		args = append(args, "--namespace", k.Namespace)
	} else {
		args = append(args, "--all-namespaces")
	}
	return args
}

// List implements Lister.
func (k *Kubectl) List(ctx context.Context, kind Kind) ([]byte, error) {
	path := k.Path
	if path == "" {
		path = "kubectl"
	}
	run := k.Run
	if run == nil {
		run = func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			var out, errb bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &errb
			err := cmd.Run()
			return out.Bytes(), errb.Bytes(), err
		}
	}
	out, stderr, err := run(ctx, path, k.Args(kind)...)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if strings.Contains(msg, "doesn't have a resource type") || strings.Contains(msg, "the server could not find the requested resource") || strings.Contains(msg, "no matches for kind") {
			return nil, ErrNotInstalled
		}
		var ee *exec.Error
		if errors.As(err, &ee) {
			return nil, fmt.Errorf("kubectl not found (%s): install it or set kubernetes.kubectl in the config", path)
		}
		if msg == "" {
			msg = err.Error()
		}
		msg = firstLine(msg)
		if k.Namespace == "" && strings.Contains(msg, "forbidden") && strings.Contains(msg, "at the cluster scope") {
			msg += " (no cluster-wide list permission: set kubernetes.namespace in the config)"
		}
		return nil, fmt.Errorf("kubectl: %s", msg)
	}
	return out, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// Source is where a resource reads from or writes to in Infisical.
type Source struct {
	ProjectID   string
	ProjectSlug string
	Env         string
	Path        string
	Recursive   bool
	Name        string // dynamic secret name
}

func (s Source) String() string {
	p := s.ProjectSlug
	if p == "" {
		p = s.ProjectID
	}
	out := fmt.Sprintf("%s %s:%s", p, s.Env, pathOr(s.Path))
	if s.Recursive {
		out += "/**"
	}
	if s.Name != "" {
		out += " " + s.Name
	}
	return out
}

func pathOr(p string) string {
	if p == "" {
		return "/"
	}
	return p
}

// Condition is a metav1.Condition.
type Condition struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason"`
	Message            string    `json:"message"`
	LastTransitionTime time.Time `json:"lastTransitionTime"`
}

// Health of a resource.
type Health int

// Health values.
const (
	Healthy Health = iota
	Pending        // no status yet / stale
	Failing
)

func (h Health) String() string { return [...]string{"synced", "pending", "failing"}[h] }

// Resource is one operator object, normalized across versions.
type Resource struct {
	Kind       Kind
	Namespace  string
	Name       string
	Created    time.Time
	Generation int64
	Observed   int64

	Sources []Source
	Targets []string // "Secret ns/name", "ConfigMap ns/name", or Infisical targets for pushes
	AuthRef string   // ns/name of an InfisicalAuth (v1beta1)
	Auth    string   // auth method
	Address string   // connections; host for legacy resources
	Refresh time.Duration
	Instant bool

	Health   Health
	Status   string // short: synced / failing / pending / stale / ready / not ready
	Message  string
	LastSync time.Time // last successful reconcile (v1beta1 only; zero if unknown)
	Since    time.Time // when the current health state began
	Affected string    // deployments restarted on change
	Lease    *Lease
	Conds    []Condition
	Managed  int // pushed secrets (push status.managedSecrets)
}

// Lease is a dynamic secret lease's status.
type Lease struct {
	ID      string
	Expires time.Time
	Renewed time.Time
}

// Key is unique per resource.
func (r Resource) Key() string { return r.Kind.Kind + "/" + r.Namespace + "/" + r.Name }

// Ref is namespace/name.
func (r Resource) Ref() string { return r.Namespace + "/" + r.Name }

// raw JSON helpers ---------------------------------------------------------

type obj = map[string]any

func m(o obj, path ...string) obj {
	for _, p := range path {
		next, _ := o[p].(map[string]any)
		if next == nil {
			return obj{}
		}
		o = next
	}
	return o
}

func s(o obj, key string) string {
	switch v := o[key].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

func b(o obj, key string) bool { v, _ := o[key].(bool); return v }

func arr(o obj, key string) []obj {
	list, _ := o[key].([]any)
	out := make([]obj, 0, len(list))
	for _, x := range list {
		if mo, ok := x.(map[string]any); ok {
			out = append(out, mo)
		}
	}
	return out
}

func ts(v string) time.Time {
	t, _ := time.Parse(time.RFC3339, v)
	return t
}

func i64(o obj, key string) int64 {
	f, _ := o[key].(float64)
	return int64(f)
}

func nsName(o obj, defNS string) string {
	name := s(o, "name")
	if name == "" {
		return ""
	}
	ns := s(o, "namespace")
	if ns == "" {
		ns = defNS
	}
	return ns + "/" + name
}

// Parse turns a `kubectl get -o json` list into resources.
func Parse(k Kind, data []byte, now time.Time) ([]Resource, error) {
	var list struct {
		Items []obj `json:"items"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("%s: %w", k.Plural, err)
	}
	out := make([]Resource, 0, len(list.Items))
	for _, it := range list.Items {
		out = append(out, parseOne(k, it, now))
	}
	return out, nil
}

func parseOne(k Kind, it obj, now time.Time) Resource {
	md, spec, status := m(it, "metadata"), m(it, "spec"), m(it, "status")
	r := Resource{Kind: k, Namespace: s(md, "namespace"), Name: s(md, "name"), Created: ts(s(md, "creationTimestamp")),
		Generation: i64(md, "generation"), Observed: i64(status, "observedGeneration")}
	for _, c := range arr(status, "conditions") {
		r.Conds = append(r.Conds, Condition{Type: s(c, "type"), Status: s(c, "status"), Reason: s(c, "reason"), Message: s(c, "message"), LastTransitionTime: ts(s(c, "lastTransitionTime"))})
	}
	cond := func(t string) (Condition, bool) {
		for _, c := range r.Conds {
			if c.Type == Group+"/"+t {
				return c, true
			}
		}
		return Condition{}, false
	}
	refreshOf := func(v string) time.Duration {
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0
		}
		return d
	}

	if k.Version == "v1beta1" {
		r.AuthRef = nsName(m(spec, "infisicalAuthRef"), r.Namespace)
		if c, ok := cond("LastReconcileAuthMethod"); ok {
			r.Auth = c.Message
		}
		if c, ok := cond("LastReconcileAffectedDeployments"); ok {
			r.Affected = c.Message
		}
	}

	switch {
	case k.Kind == "InfisicalStaticSecret":
		for _, src := range arr(spec, "sources") {
			r.Sources = append(r.Sources, Source{ProjectID: s(src, "projectId"), ProjectSlug: s(src, "projectSlug"), Env: s(src, "environmentSlug"), Path: s(src, "secretPath"), Recursive: b(src, "recursive")})
		}
		for _, t := range arr(spec, "targets") {
			r.Targets = append(r.Targets, fmt.Sprintf("%s %s", or(s(t, "kind"), "Secret"), nsName(t, r.Namespace)))
		}
		so := m(spec, "syncOptions")
		r.Refresh, r.Instant = refreshOf(s(so, "refreshInterval")), b(so, "instantUpdates")
	case k.Kind == "InfisicalStaticSecretPush":
		for _, src := range arr(m(spec, "sources"), "secrets") {
			r.Targets = append(r.Targets, "from Secret "+nsName(src, r.Namespace))
		}
		for _, t := range arr(spec, "targets") {
			r.Sources = append(r.Sources, Source{ProjectID: s(t, "projectId"), ProjectSlug: s(t, "projectSlug"), Env: s(t, "environmentSlug"), Path: s(t, "secretPath")})
		}
		r.Refresh = refreshOf(s(m(spec, "syncOptions"), "refreshInterval"))
		if ms, ok := status["managedSecrets"].(map[string]any); ok {
			r.Managed = len(ms)
		}
	case k.Kind == "InfisicalDynamicSecretLease":
		ds := m(spec, "dynamicSecret")
		r.Sources = []Source{{ProjectID: s(ds, "projectId"), ProjectSlug: s(ds, "projectSlug"), Env: s(ds, "environmentSlug"), Path: s(ds, "secretPath"), Name: s(ds, "name")}}
		for _, t := range arr(spec, "targets") {
			r.Targets = append(r.Targets, "Secret "+nsName(t, r.Namespace))
		}
		r.Lease = parseLease(m(status, "lease"))
	case k.Kind == "InfisicalAuth":
		r.Auth = s(spec, "method")
		r.AuthRef = nsName(m(spec, "infisicalConnectionRef"), r.Namespace)
	case k.Kind == "InfisicalConnection":
		r.Address = s(spec, "address")
	case k.Kind == "InfisicalSecret":
		auth := m(spec, "authentication")
		for _, method := range []string{"universalAuth", "kubernetesAuth", "awsIamAuth", "azureAuth", "gcpIdTokenAuth", "gcpIamAuth", "ldapAuth", "serviceToken", "serviceAccount"} {
			a := m(auth, method)
			sc := m(a, "secretsScope")
			if len(a) == 0 || (len(sc) == 0 && method != "serviceAccount") {
				continue
			}
			r.Auth = method
			r.Sources = append(r.Sources, Source{ProjectID: s(sc, "projectId"), ProjectSlug: s(sc, "projectSlug"), Env: s(sc, "envSlug"), Path: s(sc, "secretsPath"), Recursive: b(sc, "recursive")})
			break
		}
		if ref := m(spec, "managedSecretReference"); s(ref, "secretName") != "" {
			r.Targets = append(r.Targets, "Secret "+or(s(ref, "secretNamespace"), r.Namespace)+"/"+s(ref, "secretName"))
		}
		for _, ref := range arr(spec, "managedKubeSecretReferences") {
			r.Targets = append(r.Targets, "Secret "+or(s(ref, "secretNamespace"), r.Namespace)+"/"+s(ref, "secretName"))
		}
		for _, ref := range arr(spec, "managedKubeConfigMapReferences") {
			r.Targets = append(r.Targets, "ConfigMap "+or(s(ref, "configMapNamespace"), r.Namespace)+"/"+s(ref, "configMapName"))
		}
		r.Address = s(spec, "hostAPI")
		if n, ok := spec["resyncInterval"].(float64); ok && n > 0 {
			r.Refresh = time.Duration(n) * time.Second
		}
		r.Instant = b(spec, "instantUpdates")
		// Newer v1alpha1 versions moved these into syncConfig.
		if sc := m(spec, "syncConfig"); len(sc) > 0 {
			if d := refreshOf(s(sc, "resyncInterval")); d > 0 {
				r.Refresh = d
			}
			r.Instant = r.Instant || b(sc, "instantUpdates")
		}
	case k.Kind == "InfisicalPushSecret":
		d := m(spec, "destination")
		r.Sources = []Source{{ProjectID: s(d, "projectId"), ProjectSlug: s(d, "projectSlug"), Env: s(d, "environmentSlug"), Path: s(d, "secretsPath")}}
		if src := m(spec, "push", "secret"); s(src, "secretName") != "" {
			r.Targets = append(r.Targets, "from Secret "+or(s(src, "secretNamespace"), r.Namespace)+"/"+s(src, "secretName"))
		}
		r.Auth = legacyAuth(m(spec, "authentication"))
		r.Address = s(spec, "hostAPI")
		r.Refresh = refreshOf(s(spec, "resyncInterval"))
		if ms, ok := status["managedSecrets"].(map[string]any); ok {
			r.Managed = len(ms)
		}
	case k.Kind == "InfisicalDynamicSecret":
		ds := m(spec, "dynamicSecret")
		r.Sources = []Source{{ProjectID: s(ds, "projectId"), ProjectSlug: s(ds, "projectSlug"), Env: s(ds, "environmentSlug"), Path: s(ds, "secretsPath"), Name: s(ds, "secretName")}}
		if ref := m(spec, "managedSecretReference"); s(ref, "secretName") != "" {
			r.Targets = append(r.Targets, "Secret "+or(s(ref, "secretNamespace"), r.Namespace)+"/"+s(ref, "secretName"))
		}
		r.Auth = legacyAuth(m(spec, "authentication"))
		r.Address = s(spec, "hostAPI")
		r.Lease = parseLease(m(status, "lease"))
	}

	// Status: v1beta1 uses LastReconcileStatus / IsReady; v1alpha1 uses
	// per-kind conditions. Any False condition counts as a failure.
	r.Health, r.Status = Pending, "pending"
	primary := map[string]string{
		"InfisicalStaticSecret": "LastReconcileStatus", "InfisicalStaticSecretPush": "LastReconcileStatus", "InfisicalDynamicSecretLease": "LastReconcileStatus",
		"InfisicalAuth": "IsReady", "InfisicalConnection": "IsReady",
		"InfisicalSecret": "ReadyToSyncSecrets", "InfisicalPushSecret": "Reconcile", "InfisicalDynamicSecret": "Reconcile",
	}[k.Kind]
	if c, ok := cond(primary); ok && (c.Status == "True" || c.Status == "False") {
		r.Message, r.Since = c.Message, c.LastTransitionTime
		if ConditionFailed(k, c) {
			r.Health, r.Status = Failing, "failing"
		} else {
			r.Health, r.Status = Healthy, "synced"
		}
	}
	// The operator writes the time into the message; lastTransitionTime
	// only moves when the status flips, so it would be the first success.
	if c, ok := cond("LastSuccessfulReconcileAt"); ok {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(c.Message)); err == nil {
			r.LastSync = t
		} else {
			r.LastSync = c.LastTransitionTime
		}
	}
	for _, c := range r.Conds {
		if r.Health != Failing && ConditionFailed(k, c) {
			r.Health, r.Status, r.Message, r.Since = Failing, "failing", c.Message, c.LastTransitionTime
		}
	}
	if r.Health == Pending && r.Message == "" && len(r.Conds) == 0 {
		r.Message = "no status yet: the operator has not reconciled this resource (is it running and watching this namespace?)"
	}
	if b(status, "error") && r.Health != Failing {
		r.Health, r.Status = Failing, "failing"
	}
	if k.Role == "auth" || k.Role == "connection" {
		switch r.Health {
		case Healthy:
			r.Status = "ready"
		case Failing:
			r.Status = "not ready"
		}
	}
	// Stale: the operator stopped reconciling (e.g. it is down).
	if r.Health == Healthy && r.Refresh > 0 && !r.LastSync.IsZero() && !r.Instant && k.Role != "auth" && k.Role != "connection" {
		if now.Sub(r.LastSync) > 3*r.Refresh+5*time.Minute && k.Version == "v1beta1" {
			r.Health, r.Status = Pending, "stale"
			r.Message = fmt.Sprintf("no successful sync for %s (refresh every %s); is the operator running?", now.Sub(r.LastSync).Round(time.Minute), r.Refresh)
		}
	}
	if r.Generation > 0 && r.Observed > 0 && r.Observed < r.Generation && r.Health == Healthy {
		r.Health, r.Status = Pending, "pending"
		r.Message = "spec changed; waiting for the operator"
	}
	if r.Lease != nil && !r.Lease.Expires.IsZero() && r.Lease.Expires.Before(now) {
		r.Health, r.Status, r.Message = Failing, "failing", "lease expired "+now.Sub(r.Lease.Expires).Round(time.Minute).String()+" ago"
	}
	return r
}

// ConditionFailed reports whether a condition signals a failure. Most conditions
// are "good when True", but the legacy push controller's are inverted:
// FailedTo* are True on failure, and InfisicalPushSecret's Reconcile is True
// (reason "Error") when it failed.
func ConditionFailed(k Kind, c Condition) bool {
	short := strings.TrimPrefix(c.Type, Group+"/")
	switch {
	case short == "AutoRedeployReady" || short == "LastReconcileAffectedDeployments" || short == "LastReconcileAuthMethod" || short == "AuthMethod" || short == "LastSuccessfulReconcileAt":
		return false // informational
	case strings.HasPrefix(short, "FailedTo"):
		return c.Status == "True"
	case k.Kind == "InfisicalPushSecret" && short == "Reconcile":
		return c.Status == "True"
	}
	return c.Status == "False"
}

func parseLease(l obj) *Lease {
	if s(l, "id") == "" {
		return nil
	}
	return &Lease{ID: s(l, "id"), Expires: ts(s(l, "expiresAt")), Renewed: ts(s(l, "lastRenewedAt"))}
}

func legacyAuth(auth obj) string {
	for _, method := range []string{"universalAuth", "kubernetesAuth", "awsIamAuth", "azureAuth", "gcpIdTokenAuth", "gcpIamAuth", "ldapAuth"} {
		if len(m(auth, method)) > 0 {
			return method
		}
	}
	return ""
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Result is everything found in a cluster.
type Result struct {
	Context   string
	Resources []Resource
	Missing   []string // kinds whose CRD is not installed
	Errors    map[string]error
}

// Fetch lists every kind concurrently. It fails only if no kind could be
// read at all and at least one returned a real error.
func Fetch(ctx context.Context, l Lister, now time.Time) (Result, error) {
	res := Result{Context: l.Context(), Errors: map[string]error{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, k := range Kinds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data, err := l.List(ctx, k)
			var items []Resource
			if err == nil {
				items, err = Parse(k, data, now)
			}
			mu.Lock()
			defer mu.Unlock()
			switch {
			case errors.Is(err, ErrNotInstalled):
				res.Missing = append(res.Missing, k.Kind)
			case err != nil:
				res.Errors[k.Kind] = err
			default:
				res.Resources = append(res.Resources, items...)
			}
		}()
	}
	wg.Wait()
	sort.Strings(res.Missing)
	sort.SliceStable(res.Resources, func(i, j int) bool {
		a, b := res.Resources[i], res.Resources[j]
		if a.Health != b.Health {
			return a.Health > b.Health
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	if len(res.Errors) > 0 && len(res.Missing)+len(res.Errors) == len(Kinds) {
		for _, k := range Kinds {
			if err, ok := res.Errors[k.Kind]; ok {
				return res, err
			}
		}
	}
	if len(res.Missing) == len(Kinds) {
		return res, errors.New("the Infisical operator CRDs are not installed in this cluster")
	}
	return res, nil
}

// Matches reports whether a source refers to the given project and folder:
// the same project (by ID or slug) and environment, and either the same path
// or, for recursive sources, a parent of it.
func (s Source) Matches(projectID, projectSlug, env, path string) bool {
	if !(s.ProjectID != "" && s.ProjectID == projectID) && !(s.ProjectSlug != "" && s.ProjectSlug == projectSlug) {
		return false
	}
	if s.Env != env {
		return false
	}
	sp, p := strings.TrimRight(pathOr(s.Path), "/"), strings.TrimRight(pathOr(path), "/")
	if sp == p {
		return true
	}
	return s.Recursive && (sp == "" || strings.HasPrefix(p+"/", sp+"/"))
}
