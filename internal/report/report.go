// Package report runs infi9's health checks headlessly: expiring
// certificates and credentials, failing syncs and rotations, open secret
// scanning findings, unreachable gateways and broken app connections. The
// CLI (`infi9 report`, `infi9 status`) and the TUI share it.
package report

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/moexx399/infi9/internal/infisical"
	"github.com/moexx399/infi9/internal/kube"
)

// Severity of an item or check.
type Severity int

// Severities, ordered; they double as Nagios-style exit codes.
const (
	OK Severity = iota
	Warn
	Crit
	Unknown
)

func (s Severity) String() string {
	return [...]string{"ok", "warn", "crit", "unknown"}[s]
}

// MarshalText implements encoding.TextMarshaler.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (s *Severity) UnmarshalText(b []byte) error {
	for i, n := range []string{"ok", "warn", "crit", "unknown"} {
		if string(b) == n {
			*s = Severity(i)
			return nil
		}
	}
	return fmt.Errorf("unknown severity %q", b)
}

// Check names.
const (
	CheckExpiry      = "expiry"
	CheckSyncs       = "syncs"
	CheckRotations   = "rotations"
	CheckFindings    = "findings"
	CheckGateways    = "gateways"
	CheckConnections = "connections"
	CheckKubernetes  = "kubernetes"
)

// AllChecks lists every check in display order. kubernetes only runs by
// default when Options.KubeByDefault is set.
var AllChecks = []string{CheckExpiry, CheckSyncs, CheckRotations, CheckFindings, CheckGateways, CheckConnections, CheckKubernetes}

// Item is one problem (or, for some checks, one healthy object).
type Item struct {
	Check    string    `json:"check"`
	Severity Severity  `json:"severity"`
	Kind     string    `json:"kind"`
	Name     string    `json:"name"`
	Where    string    `json:"where,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	At       time.Time `json:"at,omitzero"`
	ID       string    `json:"id,omitempty"`
}

// CheckResult summarises one check.
type CheckResult struct {
	Name     string   `json:"name"`
	Severity Severity `json:"severity"`
	Problems int      `json:"problems"`
	Checked  int      `json:"checked"`
	Skipped  []string `json:"skipped,omitempty"` // things the identity could not read
	Error    string   `json:"error,omitempty"`
}

// Report is the result of a run.
type Report struct {
	Context   string        `json:"context"`
	Host      string        `json:"host"`
	Generated time.Time     `json:"generated"`
	Window    string        `json:"window"`
	Severity  Severity      `json:"severity"`
	Checks    []CheckResult `json:"checks"`
	Items     []Item        `json:"items"`
}

// Options configures a run.
type Options struct {
	Checks []string      // empty = all
	Window time.Duration // expiry warning window; default 30 days
	// Critical is the expiry window that counts as critical; default 7 days.
	Critical time.Duration
	OrgID    string
	Context  string
	Now      func() time.Time
	// Kube reads the clusters for the kubernetes check (several clusters
	// prefix item names with the kubeconfig context).
	Kube []kube.Lister
	// KubeByDefault includes the kubernetes check when no checks are named.
	KubeByDefault bool
}

// Counts returns the number of crit and warn items.
func (r Report) Counts() (crit, warn int) {
	for _, it := range r.Items {
		switch it.Severity {
		case Crit:
			crit++
		case Warn:
			warn++
		}
	}
	return
}

// Run executes the selected checks concurrently. It only returns an error
// when nothing could be checked at all (e.g. the project list failed).
func Run(ctx context.Context, api infisical.API, o Options) (Report, error) {
	if o.Window <= 0 {
		o.Window = 30 * 24 * time.Hour
	}
	if o.Critical <= 0 {
		o.Critical = 7 * 24 * time.Hour
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	checks := o.Checks
	if len(checks) == 0 {
		for _, c := range AllChecks {
			if c != CheckKubernetes || (o.KubeByDefault && len(o.Kube) > 0) {
				checks = append(checks, c)
			}
		}
	}
	for _, c := range checks {
		if !contains(AllChecks, c) {
			return Report{}, fmt.Errorf("unknown check %q (known: %s)", c, strings.Join(AllChecks, ", "))
		}
	}
	r := Report{Context: o.Context, Host: api.Host(), Generated: o.Now(), Window: fmtDays(o.Window)}
	ps, err := api.ListProjects(ctx)
	if err != nil {
		return r, err
	}
	run := &runner{api: api, o: o, ps: ps, now: o.Now()}
	results := make([]CheckResult, len(checks))
	var wg sync.WaitGroup
	for i, name := range checks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = run.check(ctx, name)
		}()
	}
	wg.Wait()
	r.Checks = results
	r.Items = run.items
	sort.SliceStable(r.Items, func(i, j int) bool {
		a, b := r.Items[i], r.Items[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Check != b.Check {
			return indexOf(AllChecks, a.Check) < indexOf(AllChecks, b.Check)
		}
		if !a.At.Equal(b.At) {
			return a.At.Before(b.At)
		}
		return a.Name < b.Name
	})
	for _, c := range results {
		if c.Severity > r.Severity {
			r.Severity = c.Severity
		}
	}
	return r, nil
}

type runner struct {
	api   infisical.API
	o     Options
	ps    []infisical.Project
	now   time.Time
	mu    sync.Mutex
	items []Item
}

func (r *runner) add(it Item) {
	r.mu.Lock()
	r.items = append(r.items, it)
	r.mu.Unlock()
}

func (r *runner) check(ctx context.Context, name string) CheckResult {
	res := CheckResult{Name: name}
	var problems []Item
	add := func(it Item) {
		it.Check = name
		if it.Severity > OK {
			problems = append(problems, it)
		}
	}
	var err error
	switch name {
	case CheckExpiry:
		res.Checked, res.Skipped, err = r.expiry(ctx, add)
	case CheckSyncs:
		res.Checked, res.Skipped, err = r.syncs(ctx, add)
	case CheckRotations:
		res.Checked, res.Skipped, err = r.rotations(ctx, add)
	case CheckFindings:
		res.Checked, res.Skipped, err = r.findings(ctx, add)
	case CheckGateways:
		res.Checked, res.Skipped, err = r.gateways(ctx, add)
	case CheckConnections:
		res.Checked, res.Skipped, err = r.connections(ctx, add)
	case CheckKubernetes:
		res.Checked, res.Skipped, err = r.kubernetes(ctx, add)
	}
	for _, it := range problems {
		r.add(it)
		if it.Severity > res.Severity {
			res.Severity = it.Severity
		}
	}
	res.Problems = len(problems)
	if err != nil {
		res.Error = err.Error()
		if res.Severity < Unknown && res.Checked == 0 {
			res.Severity = Unknown
		}
	}
	return res
}

// projects runs f for each project of the given types (semaphore of 4).
// Projects whose call fails are returned as skipped.
func (r *runner) projects(ctx context.Context, types []string, f func(p infisical.Project) (int, error)) (checked int, skipped []string) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, p := range r.ps {
		t := p.Type
		if t == "" {
			t = infisical.ProjectSecretManager
		}
		if !contains(types, t) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			n, err := f(p)
			mu.Lock()
			defer mu.Unlock()
			checked += n
			if err != nil {
				skipped = append(skipped, p.Name)
			}
		}()
	}
	wg.Wait()
	sort.Strings(skipped)
	return
}

func (r *runner) expirySeverity(at time.Time) Severity {
	switch d := at.Sub(r.now); {
	case d < r.o.Critical:
		return Crit
	case d < r.o.Window:
		return Warn
	}
	return OK
}

func (r *runner) expiry(ctx context.Context, add func(Item)) (int, []string, error) {
	var mu sync.Mutex
	locked := func(it Item) { mu.Lock(); add(it); mu.Unlock() }
	checked, skipped := r.projects(ctx, []string{infisical.ProjectCertManager}, func(p infisical.Project) (int, error) {
		certs, err := r.api.ListCertificates(ctx, p.ID)
		if err != nil {
			return 0, err
		}
		n := 0
		for _, c := range certs {
			if c.Status == "revoked" || c.NotAfter.IsZero() || c.RenewedByID != "" {
				continue
			}
			n++
			detail := c.CAName
			if c.RenewBeforeDays > 0 {
				detail = strings.TrimSpace(detail + fmt.Sprintf(" (auto-renews %dd before)", c.RenewBeforeDays))
			}
			locked(Item{Severity: r.expirySeverity(c.NotAfter), Kind: "certificate", Name: c.CommonName, Where: p.Name, Detail: detail, At: c.NotAfter, ID: c.ID})
		}
		if cas, err := r.api.ListCAs(ctx, p.ID); err == nil {
			for _, ca := range cas {
				if ca.NotAfter.IsZero() || (ca.Status != "" && ca.Status != "active") {
					continue
				}
				n++
				locked(Item{Severity: r.expirySeverity(ca.NotAfter), Kind: "ca", Name: ca.Name, Where: p.Name, Detail: ca.Type + " CA", At: ca.NotAfter, ID: ca.ID})
			}
		}
		return n, nil
	})
	if r.o.OrgID != "" {
		ids, err := r.api.ListOrgIdentities(ctx, r.o.OrgID)
		if err != nil {
			skipped = append(skipped, "machine identities")
		}
		var wg sync.WaitGroup
		sem := make(chan struct{}, 4)
		for _, id := range ids {
			if !contains(id.AuthMethods, "universal-auth") {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				secrets, err := r.api.ListClientSecrets(ctx, id.ID)
				if err != nil {
					mu.Lock()
					skipped = append(skipped, "client secrets of "+id.Name)
					mu.Unlock()
					return
				}
				for _, s := range secrets {
					if s.Revoked || s.ExpiresAt().IsZero() {
						continue
					}
					mu.Lock()
					checked++
					mu.Unlock()
					locked(Item{Severity: r.expirySeverity(s.ExpiresAt()), Kind: "client secret", Name: id.Name + " " + s.Prefix + "…", Where: "identity", Detail: s.Description, At: s.ExpiresAt(), ID: s.ID})
				}
			}()
		}
		wg.Wait()
	}
	return checked, skipped, nil
}

func (r *runner) syncs(ctx context.Context, add func(Item)) (int, []string, error) {
	var mu sync.Mutex
	checked, skipped := r.projects(ctx, []string{infisical.ProjectSecretManager, infisical.ProjectCertManager}, func(p infisical.Project) (int, error) {
		if p.Type == infisical.ProjectCertManager {
			list, err := r.api.ListPkiSyncs(ctx, p.ID)
			mu.Lock()
			defer mu.Unlock()
			for _, s := range list {
				sev := OK
				if s.SyncStatus == "failed" {
					sev = Crit
				}
				add(Item{Severity: sev, Kind: "certificate sync", Name: s.Name, Where: p.Name, Detail: s.Destination + ": " + s.LastSyncMessage, At: s.LastSyncedAt, ID: s.ID})
			}
			return len(list), err
		}
		list, err := r.api.ListSecretSyncs(ctx, p.ID)
		mu.Lock()
		defer mu.Unlock()
		for _, s := range list {
			sev := OK
			if s.SyncStatus == "failed" {
				sev = Crit
			}
			add(Item{Severity: sev, Kind: "secret sync", Name: s.Name, Where: p.Name, Detail: s.Destination + ": " + s.LastSyncMessage, At: s.LastSyncedAt, ID: s.ID})
		}
		return len(list), err
	})
	return checked, skipped, nil
}

func (r *runner) rotations(ctx context.Context, add func(Item)) (int, []string, error) {
	var mu sync.Mutex
	checked, skipped := r.projects(ctx, []string{infisical.ProjectSecretManager}, func(p infisical.Project) (int, error) {
		list, err := r.api.ListSecretRotations(ctx, p.ID)
		mu.Lock()
		defer mu.Unlock()
		for _, rot := range list {
			sev, detail := OK, rot.Type
			switch {
			case rot.RotationStatus == "failed":
				sev, detail = Crit, rot.Type+": "+rot.LastRotationMessage
			case rot.IsAutoRotationEnabled && !rot.NextRotationAt.IsZero() && rot.NextRotationAt.Before(r.now.Add(-time.Hour)):
				sev, detail = Warn, rot.Type+": overdue"
			}
			add(Item{Severity: sev, Kind: "rotation", Name: rot.Name, Where: p.Name, Detail: detail, At: rot.NextRotationAt, ID: rot.ID})
		}
		return len(list), err
	})
	return checked, skipped, nil
}

func (r *runner) findings(ctx context.Context, add func(Item)) (int, []string, error) {
	var mu sync.Mutex
	checked, skipped := r.projects(ctx, []string{infisical.ProjectSecretScanning}, func(p infisical.Project) (int, error) {
		list, err := r.api.ListScanFindings(ctx, p.ID)
		mu.Lock()
		defer mu.Unlock()
		for _, f := range list {
			if f.Status != "unresolved" {
				continue
			}
			sev := Warn
			if f.Severity == "high" || f.Severity == "critical" {
				sev = Crit
			}
			loc := f.ResourceName
			if f.Details != nil {
				loc = fmt.Sprintf("%s %s:%d", f.ResourceName, f.Details.File, f.Details.StartLine)
			}
			add(Item{Severity: sev, Kind: f.Severity + " finding", Name: f.Rule, Where: p.Name, Detail: loc, At: f.LastDetectedAt, ID: f.ID})
		}
		return len(list), err
	})
	return checked, skipped, nil
}

// GatewayStatus is a gateway or relay with its computed health.
type GatewayStatus struct {
	Kind     string // "gateway" or "relay"
	ID       string
	Name     string
	Status   string // healthy, unreachable, unregistered
	Severity Severity
	Via      string
	LastSeen time.Time
	Version  string
	Count    int // connected resources (gateways)
}

// Gateways evaluates gateways and relays with the web app's rules.
func Gateways(ctx context.Context, api infisical.API, now time.Time) ([]GatewayStatus, []string, error) {
	var out []GatewayStatus
	var skipped []string
	relays, rerr := api.ListRelays(ctx)
	if rerr != nil {
		skipped = append(skipped, "relays")
	}
	relayName := map[string]string{}
	for _, rl := range relays {
		relayName[rl.ID] = rl.Name
		st, sev := "healthy", OK
		switch {
		case rl.Heartbeat.IsZero():
			st, sev = "unregistered", Warn
		case !rl.Healthy(now):
			st, sev = "unreachable", Crit
		}
		out = append(out, GatewayStatus{Kind: "relay", ID: rl.ID, Name: rl.Name, Status: st, Severity: sev, Via: rl.Host, LastSeen: rl.Heartbeat})
	}
	gws, gerr := api.ListGateways(ctx)
	if gerr != nil {
		skipped = append(skipped, "gateways")
	}
	for _, g := range gws {
		st, sev := "healthy", OK
		switch {
		case !g.Registered():
			st, sev = "unregistered", Warn
		case !g.Healthy(now):
			st, sev = "unreachable", Crit
		}
		var via []string
		if g.DirectAddress != "" {
			via = append(via, "direct "+g.DirectAddress)
		}
		if g.RelayID != "" {
			n := relayName[g.RelayID]
			if n == "" {
				n = g.RelayID
			}
			via = append(via, "relay "+n)
		}
		out = append(out, GatewayStatus{Kind: "gateway", ID: g.ID, Name: g.Name, Status: st, Severity: sev, Via: strings.Join(via, ", "),
			LastSeen: g.LastSeen(), Version: g.CLIVersion, Count: g.ResourceCount})
	}
	if rerr != nil && gerr != nil {
		return nil, skipped, gerr
	}
	return out, skipped, nil
}

func (r *runner) gateways(ctx context.Context, add func(Item)) (int, []string, error) {
	list, skipped, err := Gateways(ctx, r.api, r.now)
	for _, g := range list {
		add(Item{Severity: g.Severity, Kind: g.Kind, Name: g.Name, Where: g.Via, Detail: g.Status, At: g.LastSeen, ID: g.ID})
	}
	return len(list), skipped, err
}

// ConnectionStatus is an app connection with what depends on it.
type ConnectionStatus struct {
	Conn           infisical.AppConnection
	Status         string
	Severity       Severity
	Problems       []string
	Syncs          int
	FailingSyncs   int
	Rotations      int
	FailingRotates int
	Gateway        string
}

// Connections evaluates app connections: their own credential rotation,
// their gateway, and the syncs and rotations that use them.
func Connections(ctx context.Context, api infisical.API, ps []infisical.Project, now time.Time) ([]ConnectionStatus, []string, error) {
	conns, err := api.ListAppConnections(ctx)
	if err != nil {
		return nil, nil, err
	}
	var skipped []string
	gwHealth := map[string]GatewayStatus{}
	if gws, _, err := Gateways(ctx, api, now); err == nil {
		for _, g := range gws {
			if g.Kind == "gateway" {
				gwHealth[g.ID] = g
			}
		}
	}
	type use struct{ syncs, failSyncs, rots, failRots int }
	uses := map[string]*use{}
	get := func(id string) *use {
		if uses[id] == nil {
			uses[id] = &use{}
		}
		return uses[id]
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, p := range ps {
		t := p.Type
		if t == "" {
			t = infisical.ProjectSecretManager
		}
		if t != infisical.ProjectSecretManager && t != infisical.ProjectCertManager {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if t == infisical.ProjectCertManager {
				list, err := api.ListPkiSyncs(ctx, p.ID)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					skipped = append(skipped, p.Name)
				}
				for _, s := range list {
					u := get(s.ConnectionID)
					u.syncs++
					if s.SyncStatus == "failed" {
						u.failSyncs++
					}
				}
				return
			}
			syncs, err1 := api.ListSecretSyncs(ctx, p.ID)
			rots, err2 := api.ListSecretRotations(ctx, p.ID)
			mu.Lock()
			defer mu.Unlock()
			if err1 != nil || err2 != nil {
				skipped = append(skipped, p.Name)
			}
			for _, s := range syncs {
				if s.Connection == nil {
					continue
				}
				u := get(s.Connection.ID)
				u.syncs++
				if s.SyncStatus == "failed" {
					u.failSyncs++
				}
			}
			for _, r := range rots {
				if r.Connection == nil {
					continue
				}
				u := get(r.Connection.ID)
				u.rots++
				if r.RotationStatus == "failed" {
					u.failRots++
				}
			}
		}()
	}
	wg.Wait()
	sort.Strings(skipped)
	out := make([]ConnectionStatus, 0, len(conns))
	for _, c := range conns {
		u := get(c.ID)
		cs := ConnectionStatus{Conn: c, Syncs: u.syncs, FailingSyncs: u.failSyncs, Rotations: u.rots, FailingRotates: u.failRots}
		if c.Rotation != nil && c.Rotation.RotationStatus == "failed" {
			cs.Problems = append(cs.Problems, "credential rotation failed: "+c.Rotation.LastRotationMessage)
			cs.Severity = Crit
		}
		if c.GatewayID != "" {
			g, ok := gwHealth[c.GatewayID]
			cs.Gateway = c.GatewayID
			if ok {
				cs.Gateway = g.Name
				if g.Severity == Crit {
					cs.Problems = append(cs.Problems, "gateway "+g.Name+" is unreachable")
					cs.Severity = Crit
				}
			}
		}
		if u.failSyncs > 0 || u.failRots > 0 {
			var parts []string
			if u.failSyncs > 0 {
				parts = append(parts, fmt.Sprintf("%d of %d syncs", u.failSyncs, u.syncs))
			}
			if u.failRots > 0 {
				parts = append(parts, fmt.Sprintf("%d of %d rotations", u.failRots, u.rots))
			}
			cs.Problems = append(cs.Problems, strings.Join(parts, " and ")+" using it failing")
			if cs.Severity < Warn {
				cs.Severity = Warn
			}
		}
		switch cs.Severity {
		case Crit:
			cs.Status = "broken"
		case Warn:
			cs.Status = "degraded"
		default:
			cs.Status = "ok"
		}
		out = append(out, cs)
	}
	return out, skipped, nil
}

func (r *runner) connections(ctx context.Context, add func(Item)) (int, []string, error) {
	list, skipped, err := Connections(ctx, r.api, r.ps, r.now)
	for _, c := range list {
		add(Item{Severity: c.Severity, Kind: c.Conn.App + " connection", Name: c.Conn.Name, Detail: strings.Join(c.Problems, "; "), ID: c.Conn.ID})
	}
	return len(list), skipped, err
}

func (r *runner) kubernetes(ctx context.Context, add func(Item)) (int, []string, error) {
	if len(r.o.Kube) == 0 {
		return 0, nil, errors.New("kubernetes is not configured")
	}
	var skipped []string
	checked, failed := 0, 0
	var firstErr error
	for _, l := range r.o.Kube {
		prefix := ""
		if len(r.o.Kube) > 1 {
			prefix = pickStr(l.Context(), "current") + ": "
		}
		res, err := kube.Fetch(ctx, l, r.now)
		if err != nil {
			failed++
			if firstErr == nil {
				firstErr = err
			}
			skipped = append(skipped, prefix+"cluster ("+err.Error()+")")
			continue
		}
		for k := range res.Errors {
			skipped = append(skipped, prefix+k)
		}
		for _, x := range res.Resources {
			sev := OK
			switch x.Health {
			case kube.Failing:
				sev = Crit
			case kube.Pending:
				sev = Warn
			}
			var src []string
			for _, s := range x.Sources {
				src = append(src, s.String())
			}
			kind := x.Kind.Kind
			if x.Kind.Role == "issuer" {
				kind = x.Kind.Short // "Issuer" exists in two API groups
			}
			add(Item{Severity: sev, Kind: kind, Name: prefix + x.Ref(), Where: strings.Join(src, "; "), Detail: x.Status + ": " + x.Message, At: x.LastSync, ID: prefix + x.Key()})
		}
		checked += len(res.Resources)
	}
	sort.Strings(skipped)
	if failed == len(r.o.Kube) {
		return 0, nil, firstErr
	}
	return checked, skipped, nil
}

func pickStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func indexOf(list []string, s string) int {
	for i, x := range list {
		if x == s {
			return i
		}
	}
	return len(list)
}

func fmtDays(d time.Duration) string { return fmt.Sprintf("%dd", int(d.Hours()/24)) }
