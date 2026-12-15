package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/moexx399/infi9/internal/kube"
	"github.com/moexx399/infi9/internal/report"
	"github.com/rivo/tview"
)

// forEachProject runs f for every project of the given types with limited
// concurrency and returns how many calls failed.
func forEachProject(ctx context.Context, ps []infisical.Project, types []string, f func(p infisical.Project) error) int {
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		failed int
	)
	sem := make(chan struct{}, 4)
	for _, p := range ps {
		want := false
		for _, t := range types {
			want = want || p.Type == t || (t == infisical.ProjectSecretManager && p.Type == "")
		}
		if !want {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if err := f(p); err != nil {
				mu.Lock()
				failed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return failed
}

func syncColor(status string) tcell.Color {
	switch status {
	case "failed":
		return colErr
	case "pending", "running", "syncing":
		return colWarn
	case "":
		return colDim
	}
	return 0
}

func sinceOrNever(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return age(t) + " ago"
}

// ---- syncs (secret + certificate) across all projects ----

type syncRow struct {
	kind, name, status, dest, project, source, message, health string
	last                                                       time.Time
	auto                                                       bool
}

func newSyncsView(a *App) *tableView {
	v := newTableView(a, "syncs", "Syncs")
	v.t.setScope("all projects")
	v.t.setColumns(column{name: "STATUS"}, column{name: "NAME"}, column{name: "KIND"}, column{name: "DESTINATION"},
		column{name: "PROJECT"}, column{name: "SOURCE"}, column{name: "AUTO"}, column{name: "LAST SYNC", right: true},
		column{name: "MESSAGE", expand: 1, max: 70})
	byKey := map[string]syncRow{}
	describe := func() {
		r, ok := v.t.selected()
		if !ok {
			return
		}
		s := byKey[r.key]
		iv := newInfoView(a, "describe", fmt.Sprintf("%sSync%s(%s)", tag(colTitle), tag(colTitleScope), tview.Escape(s.name)))
		iv.render = func() string {
			f := newFields()
			f.add("Name", s.name)
			f.add("Kind", s.kind)
			f.addColored("Status", dash(s.status), pickColor(syncColor(s.status), colOK))
			f.add("Destination", s.dest)
			f.add("Project", s.project)
			f.add("Source", dash(s.source))
			f.add("Auto-sync", yesNo(s.auto))
			f.add("Last sync", fmtTime(s.last))
			if s.health != "" {
				f.add("Health check", s.health)
			}
			f.addColored("Message", dash(s.message), pickColor(syncColor(s.status), colInfoValue))
			return f.String()
		}
		a.push(iv)
	}
	v.acts = []action{keyAct(tcell.KeyEnter, "enter", "Describe", describe), runeAct('d', "Describe", describe)}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		ps, err := api.ListProjects(ctx)
		if err != nil {
			return nil, err
		}
		var mu sync.Mutex
		var all []syncRow
		failed := forEachProject(ctx, ps, []string{infisical.ProjectSecretManager, infisical.ProjectCertManager}, func(p infisical.Project) error {
			if p.Type == infisical.ProjectCertManager {
				list, err := api.ListPkiSyncs(ctx, p.ID)
				mu.Lock()
				defer mu.Unlock()
				for _, s := range list {
					all = append(all, syncRow{kind: "certificates", name: s.Name, status: s.SyncStatus, dest: s.Destination, project: p.Name,
						source: s.AppConnectionName, message: s.LastSyncMessage, health: s.HealthStatus + " " + s.HealthMessage, last: s.LastSyncedAt, auto: s.IsAutoSyncEnabled})
				}
				return err
			}
			list, err := api.ListSecretSyncs(ctx, p.ID)
			mu.Lock()
			defer mu.Unlock()
			for _, s := range list {
				src := ""
				if s.Environment != nil {
					src = s.Environment.Slug
				}
				if s.Folder != nil {
					src += ":" + s.Folder.Path
				}
				all = append(all, syncRow{kind: "secrets", name: s.Name, status: s.SyncStatus, dest: s.Destination, project: p.Name,
					source: src, message: s.LastSyncMessage, last: s.LastSyncedAt, auto: s.IsAutoSyncEnabled})
			}
			return err
		})
		return func() {
			rank := func(s string) int {
				if s == "failed" {
					return 0
				}
				return 1
			}
			sort.SliceStable(all, func(i, j int) bool {
				if rank(all[i].status) != rank(all[j].status) {
					return rank(all[i].status) < rank(all[j].status)
				}
				return all[i].project+all[i].name < all[j].project+all[j].name
			})
			rows := make([]row, 0, len(all))
			nFailed := 0
			for i, s := range all {
				k := strconv.Itoa(i)
				byKey[k] = s
				if s.status == "failed" {
					nFailed++
				}
				rows = append(rows, row{key: k, color: syncColor(s.status), cells: []string{
					dash(s.status), s.name, s.kind, s.dest, s.project, dash(s.source), yesNo(s.auto), sinceOrNever(s.last), oneLine(s.message, 0),
				}})
			}
			v.t.setRows(rows)
			msg := fmt.Sprintf("%d sync(s), %d failed", len(all), nFailed)
			if failed > 0 {
				msg += fmt.Sprintf("; %d project(s) not readable", failed)
			}
			a.flash(pickColor(map[bool]tcell.Color{true: colErr}[nFailed > 0], colOK), msg)
		}, nil
	}
	return v
}

// ---- secret rotations across all secret projects ----

func newRotationsView(a *App) *tableView {
	v := newTableView(a, "rotations", "Rotations")
	v.t.setScope("all projects")
	v.t.setColumns(column{name: "STATUS"}, column{name: "NAME"}, column{name: "TYPE"}, column{name: "PROJECT"},
		column{name: "WHERE"}, column{name: "AUTO"}, column{name: "EVERY", right: true}, column{name: "LAST", right: true},
		column{name: "NEXT", right: true}, column{name: "MESSAGE", expand: 1, max: 60})
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		ps, err := api.ListProjects(ctx)
		if err != nil {
			return nil, err
		}
		type rot struct {
			p infisical.Project
			r infisical.SecretRotation
		}
		var mu sync.Mutex
		var all []rot
		failed := forEachProject(ctx, ps, []string{infisical.ProjectSecretManager}, func(p infisical.Project) error {
			list, err := api.ListSecretRotations(ctx, p.ID)
			mu.Lock()
			defer mu.Unlock()
			for _, r := range list {
				all = append(all, rot{p, r})
			}
			return err
		})
		return func() {
			sort.SliceStable(all, func(i, j int) bool {
				fi, fj := all[i].r.RotationStatus == "failed", all[j].r.RotationStatus == "failed"
				if fi != fj {
					return fi
				}
				return all[i].r.NextRotationAt.Before(all[j].r.NextRotationAt)
			})
			rows := make([]row, 0, len(all))
			for _, x := range all {
				r := x.r
				where := ""
				if r.Environment != nil {
					where = r.Environment.Slug
				}
				if r.Folder != nil {
					where += ":" + r.Folder.Path
				}
				color := tcell.Color(0)
				switch {
				case r.RotationStatus == "failed":
					color = colErr
				case !r.NextRotationAt.IsZero() && r.NextRotationAt.Before(time.Now()):
					color = colWarn
				case !r.IsAutoRotationEnabled:
					color = colDim
				}
				rows = append(rows, row{key: r.ID, color: color, cells: []string{
					dash(r.RotationStatus), r.Name, r.Type, x.p.Name, dash(where), yesNo(r.IsAutoRotationEnabled),
					fmt.Sprintf("%dd", r.RotationInterval), sinceOrNever(r.LastRotatedAt), until(r.NextRotationAt), oneLine(r.LastRotationMessage, 0),
				}})
			}
			v.t.setRows(rows)
			if failed > 0 {
				a.flash(colWarn, fmt.Sprintf("%d project(s) not readable", failed))
			}
		}, nil
	}
	return v
}

// ---- dynamic secrets and leases ----

func newDynamicView(a *App, p infisical.Project, env, path string) *tableView {
	path = infisical.CleanPath(path)
	v := newTableView(a, "dynamic", "Dynamic")
	v.t.setScope(env + ":" + path)
	v.t.setColumns(column{name: "NAME"}, column{name: "TYPE"}, column{name: "STATUS"}, column{name: "DEFAULT TTL", right: true},
		column{name: "MAX TTL", right: true}, column{name: "DETAILS", expand: 1, max: 60}, column{name: "AGE", right: true})
	v.acts = []action{keyAct(tcell.KeyEnter, "enter", "Leases", func() {
		if r, ok := v.t.selected(); ok {
			a.push(newLeasesView(a, p, env, path, r.key))
		}
	})}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		list, err := api.ListDynamicSecrets(ctx, p.Slug, env, path)
		if err != nil {
			return nil, err
		}
		return func() {
			sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
			rows := make([]row, 0, len(list))
			for _, d := range list {
				color := tcell.Color(0)
				details := d.StatusDetails
				if d.Status == "failed" || d.RevocationFailing {
					color = colErr
				}
				if d.RevocationFailing {
					details = strings.TrimSpace("revocation failing. " + details)
				}
				rows = append(rows, row{key: d.Name, color: color, cells: []string{
					d.Name, d.Type, dash(d.Status), dash(d.DefaultTTL), dash(d.MaxTTL), oneLine(details, 0), age(d.CreatedAt),
				}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

func newLeasesView(a *App, p infisical.Project, env, path, name string) *tableView {
	v := newTableView(a, "leases", "Leases")
	v.t.setScope(name)
	v.t.setColumns(column{name: "ID"}, column{name: "ENTITY"}, column{name: "STATUS"}, column{name: "EXPIRES", right: true},
		column{name: "EXPIRE AT"}, column{name: "DETAILS", expand: 1, max: 50}, column{name: "AGE", right: true})
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		list, err := api.ListDynamicSecretLeases(ctx, p.Slug, env, path, name)
		if err != nil {
			return nil, err
		}
		return func() {
			sort.Slice(list, func(i, j int) bool { return list[i].ExpireAt.Before(list[j].ExpireAt) })
			rows := make([]row, 0, len(list))
			for _, l := range list {
				color := tcell.Color(0)
				if time.Until(l.ExpireAt) < 15*time.Minute {
					color = colWarn
				}
				rows = append(rows, row{key: l.ID, color: color, cells: []string{
					l.ID, dash(l.ExternalEntityID), dash(l.Status), until(l.ExpireAt), fmtTime(l.ExpireAt), oneLine(l.StatusDetails, 0), age(l.CreatedAt),
				}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

// ---- audit logs ----

func metaString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if s := fmt.Sprint(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func auditActor(l infisical.AuditLog) string {
	if s := metaString(l.Actor.Metadata, "email", "name", "username", "identityId", "userId"); s != "" {
		return s
	}
	return l.Actor.Type
}

func auditTarget(l infisical.AuditLog) string {
	m := l.Event.Metadata
	if k := metaString(m, "secretKey"); k != "" {
		return infisical.JoinPath(metaString(m, "secretPath"), k)
	}
	if p := metaString(m, "secretPath"); p != "" {
		if n := metaString(m, "numberOfSecrets"); n != "" {
			return p + " (" + n + " secrets)"
		}
		return p
	}
	return metaString(m, "commonName", "name", "accountName", "identityName", "certId", "identityId")
}

func newAuditView(a *App, p *infisical.Project) *tableView {
	v := newTableView(a, "audit", "Audit")
	const window = 7 * 24 * time.Hour
	const page = 100
	project := p
	var logs []infisical.AuditLog
	more := true
	scope := func() {
		s := "organization, last 7d"
		if project != nil {
			s = project.Name + ", last 7d"
		}
		v.t.setScope(s)
	}
	scope()
	v.t.setColumns(column{name: "TIME"}, column{name: "ACTOR"}, column{name: "EVENT"}, column{name: "PROJECT"},
		column{name: "ENV"}, column{name: "TARGET", expand: 1, max: 60}, column{name: "IP"})
	render := func() {
		rows := make([]row, 0, len(logs))
		for i, l := range logs {
			color := tcell.Color(0)
			switch {
			case strings.HasPrefix(l.Event.Type, "delete"):
				color = colErr
			case strings.HasPrefix(l.Event.Type, "update") || strings.HasPrefix(l.Event.Type, "create"):
				color = colWarn
			case l.Event.Class == "authentication":
				color = colDim
			}
			rows = append(rows, row{key: strconv.Itoa(i), color: color, cells: []string{
				l.CreatedAt.Local().Format("01-02 15:04:05"), auditActor(l), l.Event.Type, dash(l.ProjectName),
				dash(metaString(l.Event.Metadata, "environment")), dash(auditTarget(l)), dash(l.IPAddress),
			}})
		}
		v.t.setRows(rows)
	}
	fetchPage := func(offset int) func(ctx context.Context, api infisical.API) (func(), error) {
		return func(ctx context.Context, api infisical.API) (func(), error) {
			q := infisical.AuditQuery{Since: time.Now().Add(-window), Offset: offset, Limit: page}
			if project != nil {
				q.ProjectID = project.ID
			}
			list, err := api.ListAuditLogs(ctx, q)
			if err != nil {
				return nil, err
			}
			return func() {
				if offset == 0 {
					logs = nil
				}
				logs = append(logs, list...)
				more = len(list) == page
				render()
			}, nil
		}
	}
	v.fetch = fetchPage(0)
	describe := func() {
		r, ok := v.t.selected()
		if !ok {
			return
		}
		i, _ := strconv.Atoi(r.key)
		l := logs[i]
		iv := newInfoView(a, "describe", fmt.Sprintf("%sEvent%s(%s)", tag(colTitle), tag(colTitleScope), tview.Escape(l.Event.Type)))
		iv.render = func() string {
			f := newFields()
			f.add("Time", fmtTime(l.CreatedAt))
			f.add("Event", l.Event.Type)
			f.add("Class", dash(l.Event.Class))
			f.add("Actor", auditActor(l)+" ("+l.Actor.Type+")")
			f.add("Project", dash(l.ProjectName))
			f.add("IP", dash(l.IPAddress))
			f.add("User agent", dash(l.UserAgent))
			f.section("Event metadata")
			b, _ := json.MarshalIndent(l.Event.Metadata, "", "  ")
			f.raw(tview.Escape(string(b)))
			f.section("Actor metadata")
			b, _ = json.MarshalIndent(l.Actor.Metadata, "", "  ")
			f.raw(tview.Escape(string(b)))
			return f.String()
		}
		a.push(iv)
	}
	v.acts = []action{
		keyAct(tcell.KeyEnter, "enter", "Describe", describe),
		runeAct('n', "Load more", func() {
			if !more {
				a.flash(colFlashInfo, "no older events in the last 7 days")
				return
			}
			a.load(fetchPage(len(logs)), nil)
		}),
		runeAct('p', "Project/org", func() {
			if project != nil {
				project = nil
			} else if a.project != nil {
				pr := *a.project
				project = &pr
			} else {
				a.flash(colWarn, "no project selected")
				return
			}
			scope()
			v.fetch = fetchPage(0)
			v.reload()
		}),
	}
	return v
}

// ---- expiry overview ----

type expiryItem struct {
	kind, name, where, detail string
	at                        time.Time
	open                      func()
}

var expiryWindows = []time.Duration{7 * 24 * time.Hour, 30 * 24 * time.Hour, 90 * 24 * time.Hour, 365 * 24 * time.Hour}

func newExpiryView(a *App) *tableView {
	v := newTableView(a, "expiry", "Expiring")
	win := 1
	var items []expiryItem
	var notes []string
	v.t.setColumns(column{name: "IN", right: true}, column{name: "KIND"}, column{name: "NAME"}, column{name: "WHERE"},
		column{name: "DATE"}, column{name: "DETAIL", expand: 1, max: 60})
	render := func() {
		w := expiryWindows[win]
		v.t.setScope(fmt.Sprintf("next %s", age(time.Now().Add(-w))))
		var rows []row
		for i, it := range items {
			if time.Until(it.at) > w {
				continue
			}
			color := colWarn
			if time.Until(it.at) < 0 {
				color = colErr
			}
			rows = append(rows, row{key: strconv.Itoa(i), color: color, cells: []string{
				until(it.at), it.kind, it.name, it.where, it.at.Local().Format("2006-01-02 15:04"), oneLine(it.detail, 0),
			}})
		}
		v.t.setRows(rows)
	}
	v.acts = []action{
		keyAct(tcell.KeyEnter, "enter", "Open", func() {
			if r, ok := v.t.selected(); ok {
				i, _ := strconv.Atoi(r.key)
				if items[i].open != nil {
					items[i].open()
				}
			}
		}),
		runeAct('w', "Window 7/30/90/365d", func() { win = (win + 1) % len(expiryWindows); render() }),
	}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		ps, err := api.ListProjects(ctx)
		if err != nil {
			return nil, err
		}
		var mu sync.Mutex
		var got []expiryItem
		var warn []string
		add := func(it expiryItem) { mu.Lock(); got = append(got, it); mu.Unlock() }
		forEachProject(ctx, ps, []string{infisical.ProjectCertManager}, func(p infisical.Project) error {
			certs, err := api.ListCertificates(ctx, p.ID)
			if err != nil {
				mu.Lock()
				warn = append(warn, "certificates in "+p.Name)
				mu.Unlock()
				return err
			}
			for _, c := range certs {
				if c.Status == "revoked" || c.NotAfter.IsZero() || c.RenewedByID != "" {
					continue
				}
				detail := c.CAName
				if c.RenewBeforeDays > 0 {
					detail += fmt.Sprintf(", auto-renews %dd before", c.RenewBeforeDays)
				}
				add(expiryItem{kind: "certificate", name: dash(c.CommonName), where: p.Name, detail: detail, at: c.NotAfter,
					open: func() { pr := p; a.project = &pr; a.push(newCertDescribeView(a, p, c, false)) }})
			}
			cas, err := api.ListCAs(ctx, p.ID)
			if err == nil {
				for _, ca := range cas {
					if ca.NotAfter.IsZero() || (ca.Status != "" && ca.Status != "active") {
						continue
					}
					add(expiryItem{kind: "ca", name: ca.Name, where: p.Name, detail: ca.Type + " CA", at: ca.NotAfter,
						open: func() { pr := p; a.project = &pr; a.push(newCAsView(a, p)) }})
				}
			}
			return nil
		})
		if a.who.OrgID != "" {
			ids, err := api.ListOrgIdentities(ctx, a.who.OrgID)
			if err != nil {
				warn = append(warn, "machine identities")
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
					secrets, err := api.ListClientSecrets(ctx, id.ID)
					if err != nil {
						return
					}
					for _, s := range secrets {
						if s.Revoked || s.ExpiresAt().IsZero() {
							continue
						}
						add(expiryItem{kind: "client secret", name: id.Name + " " + s.Prefix + "…", where: "identity", detail: s.Description, at: s.ExpiresAt(),
							open: func() { a.push(newClientSecretsView(a, id)) }})
					}
				}()
			}
			wg.Wait()
		}
		for _, p := range ps {
			if p.Type != infisical.ProjectPAM {
				continue
			}
			accts, err := api.ListPamAccounts(ctx, "")
			if err != nil {
				warn = append(warn, "PAM grants")
				break
			}
			for _, acc := range accts {
				if !acc.GrantExpiresAt.IsZero() {
					add(expiryItem{kind: "pam grant", name: acc.Name, where: acc.FolderName, detail: "your access grant", at: acc.GrantExpiresAt,
						open: func() { pr := p; a.project = &pr; a.push(newPamAccountsView(a, p, acc.FolderID, acc.FolderName)) }})
				}
			}
			break
		}
		return func() {
			sort.SliceStable(got, func(i, j int) bool { return got[i].at.Before(got[j].at) })
			items, notes = got, warn
			render()
			if len(notes) > 0 {
				a.flash(colWarn, "could not read: "+strings.Join(notes, ", "))
			}
		}, nil
	}
	return v
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---- pulse: one-screen health overview ----

func newPulseView(a *App) *tableView {
	v := newTableView(a, "pulse", "Pulse")
	v.t.setScope(a.ctx.Name)
	v.t.setColumns(column{name: "AREA"}, column{name: "STATUS"}, column{name: "DETAIL", expand: 1})
	opens := map[string]func(){}
	v.acts = []action{keyAct(tcell.KeyEnter, "enter", "Open", func() {
		if r, ok := v.t.selected(); ok && opens[r.key] != nil {
			opens[r.key]()
		}
	})}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		ps, err := api.ListProjects(ctx)
		if err != nil {
			return nil, err
		}
		type line struct {
			key, area, status, detail string
			color                     tcell.Color
		}
		var mu sync.Mutex
		var lines []line
		addLine := func(l line) { mu.Lock(); lines = append(lines, l); mu.Unlock() }

		counts := map[string]int{}
		for _, p := range ps {
			counts[typeLabel(p.Type)]++
		}
		var parts []string
		for _, t := range []string{"secrets", "certificates", "pam", "kms", "scanning"} {
			if counts[t] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", counts[t], t))
			}
		}
		addLine(line{key: "1projects", area: "Projects", status: strconv.Itoa(len(ps)), detail: strings.Join(parts, ", ")})

		var wg sync.WaitGroup
		run := func(f func()) { wg.Add(1); go func() { defer wg.Done(); f() }() }
		run(func() {
			var expired, soon int
			forEachProject(ctx, ps, []string{infisical.ProjectCertManager}, func(p infisical.Project) error {
				certs, err := api.ListCertificates(ctx, p.ID)
				mu.Lock()
				defer mu.Unlock()
				for _, c := range certs {
					if c.Status == "revoked" || c.NotAfter.IsZero() || c.RenewedByID != "" {
						continue
					}
					switch d := time.Until(c.NotAfter); {
					case d < 0:
						expired++
					case d < 30*24*time.Hour:
						soon++
					}
				}
				return err
			})
			color := colOK
			if soon > 0 {
				color = colWarn
			}
			if expired > 0 {
				color = colErr
			}
			addLine(line{key: "2certs", area: "Certificates", status: fmt.Sprintf("%d expired, %d within 30d", expired, soon), color: color})
		})
		run(func() {
			var total, failed int
			forEachProject(ctx, ps, []string{infisical.ProjectSecretManager, infisical.ProjectCertManager}, func(p infisical.Project) error {
				var statuses []string
				var err error
				if p.Type == infisical.ProjectCertManager {
					var l []infisical.PkiSync
					l, err = api.ListPkiSyncs(ctx, p.ID)
					for _, s := range l {
						statuses = append(statuses, s.SyncStatus)
					}
				} else {
					var l []infisical.SecretSync
					l, err = api.ListSecretSyncs(ctx, p.ID)
					for _, s := range l {
						statuses = append(statuses, s.SyncStatus)
					}
				}
				mu.Lock()
				defer mu.Unlock()
				for _, s := range statuses {
					total++
					if s == "failed" {
						failed++
					}
				}
				return err
			})
			color := colOK
			if failed > 0 {
				color = colErr
			}
			addLine(line{key: "3syncs", area: "Syncs", status: fmt.Sprintf("%d failed of %d", failed, total), color: color})
		})
		run(func() {
			var total, failed int
			forEachProject(ctx, ps, []string{infisical.ProjectSecretManager}, func(p infisical.Project) error {
				l, err := api.ListSecretRotations(ctx, p.ID)
				mu.Lock()
				defer mu.Unlock()
				for _, r := range l {
					total++
					if r.RotationStatus == "failed" {
						failed++
					}
				}
				return err
			})
			color := colOK
			if failed > 0 {
				color = colErr
			}
			addLine(line{key: "4rot", area: "Rotations", status: fmt.Sprintf("%d failed of %d", failed, total), color: color})
		})
		if a.who.Kind == "user" {
			run(func() {
				open, mine, err := changesWaiting(ctx, api, ps, a.who.ID)
				if err != nil {
					addLine(line{key: "9cr", area: "Change requests", status: "not readable", color: colDim})
					return
				}
				color := colOK
				if mine > 0 {
					color = colWarn
				}
				addLine(line{key: "9cr", area: "Change requests", status: fmt.Sprintf("%d open, %d waiting for your review", open, mine), color: color})
			})
		}
		if a.opts.Kube != nil && a.opts.KubeInPulse {
			clusters := a.kubeClusters()
			for i, l := range clusters {
				key := fmt.Sprintf("9k8s%02d", i)
				area := "Kubernetes"
				if len(clusters) > 1 {
					area = "K8s " + pick(l.Context(), "current")
				}
				run(func() {
					res, err := kube.Fetch(ctx, l, time.Now())
					if err != nil {
						addLine(line{key: key, area: area, status: "not readable", detail: oneLine(err.Error(), 60), color: colDim})
						return
					}
					var failing, pending, deprecated int
					for _, r := range res.Resources {
						switch r.Health {
						case kube.Failing:
							failing++
						case kube.Pending:
							pending++
						}
						if r.Kind.Deprecated != "" {
							deprecated++
						}
					}
					color := colOK
					if pending > 0 {
						color = colWarn
					}
					if failing > 0 {
						color = colErr
					}
					detail := pick(res.Context, "current context")
					if deprecated > 0 {
						detail += fmt.Sprintf(", %d on deprecated CRDs", deprecated)
					}
					addLine(line{key: key, area: area, status: fmt.Sprintf("%d failing, %d pending/stale of %d", failing, pending, len(res.Resources)), detail: detail, color: color})
				})
			}
		}
		run(func() {
			gws, _, err := report.Gateways(ctx, api, time.Now())
			if err != nil {
				addLine(line{key: "7gw", area: "Gateways", status: "not readable", color: colDim})
				return
			}
			down, unreg := 0, 0
			for _, g := range gws {
				switch g.Status {
				case "unreachable":
					down++
				case "unregistered":
					unreg++
				}
			}
			color := colOK
			if unreg > 0 {
				color = colWarn
			}
			if down > 0 {
				color = colErr
			}
			addLine(line{key: "7gw", area: "Gateways", status: fmt.Sprintf("%d unreachable of %d", down, len(gws)), detail: fmt.Sprintf("%d never registered", unreg), color: color})
		})
		run(func() {
			cs, _, err := report.Connections(ctx, api, ps, time.Now())
			if err != nil {
				addLine(line{key: "8conn", area: "Connections", status: "not readable", color: colDim})
				return
			}
			var broken, degraded int
			for _, c := range cs {
				switch c.Severity {
				case report.Crit:
					broken++
				case report.Warn:
					degraded++
				}
			}
			color := colOK
			if degraded > 0 {
				color = colWarn
			}
			if broken > 0 {
				color = colErr
			}
			addLine(line{key: "8conn", area: "Connections", status: fmt.Sprintf("%d broken, %d degraded of %d", broken, degraded, len(cs)), color: color})
		})
		for _, p := range ps {
			switch p.Type {
			case infisical.ProjectSecretScanning:
				run(func() {
					fs, err := api.ListScanFindings(ctx, p.ID)
					if err != nil {
						addLine(line{key: "5scan" + p.ID, area: "Scanning", status: "not readable", detail: p.Name, color: colDim})
						return
					}
					var open, high int
					for _, f := range fs {
						if f.Status == "unresolved" {
							open++
							if f.Severity == "high" || f.Severity == "critical" {
								high++
							}
						}
					}
					color := colOK
					if open > 0 {
						color = colWarn
					}
					if high > 0 {
						color = colErr
					}
					addLine(line{key: "5scan" + p.ID, area: "Scanning", status: fmt.Sprintf("%d unresolved (%d high)", open, high), detail: p.Name, color: color})
				})
			case infisical.ProjectPAM:
				run(func() {
					ss, err := api.ListPamSessions(ctx)
					active := 0
					for _, s := range ss {
						if s.Status == "active" {
							active++
						}
					}
					status := fmt.Sprintf("%d active session(s)", active)
					if err != nil {
						status = "not readable"
					}
					// Approvals are user-only; skip the doomed call for machine identities.
					if a.who.Kind == "identity" {
						addLine(line{key: "6pam", area: "PAM", status: status})
						return
					}
					if ap, err := api.ListPamApprovals(ctx); err == nil {
						status += fmt.Sprintf(", %d approval(s) waiting for you", len(ap))
					}
					addLine(line{key: "6pam", area: "PAM", status: status})
				})
			}
		}
		wg.Wait()
		return func() {
			sort.Slice(lines, func(i, j int) bool { return lines[i].key < lines[j].key })
			rows := make([]row, 0, len(lines))
			for _, l := range lines {
				rows = append(rows, row{key: l.key, color: l.color, cells: []string{l.area, l.status, l.detail}})
				switch {
				case l.key == "1projects":
					opens[l.key] = func() { a.resetStack(newProjectsView(a, "")) }
				case l.key == "2certs":
					opens[l.key] = func() { a.push(newExpiryView(a)) }
				case l.key == "3syncs":
					opens[l.key] = func() { a.push(newSyncsView(a)) }
				case l.key == "4rot":
					opens[l.key] = func() { a.push(newRotationsView(a)) }
				case strings.HasPrefix(l.key, "5scan"):
					id := strings.TrimPrefix(l.key, "5scan")
					opens[l.key] = func() { a.runCommand("proj " + id) }
				case l.key == "6pam":
					opens[l.key] = func() { a.runCommand("approvals") }
				case l.key == "7gw":
					opens[l.key] = func() { a.push(newGatewaysView(a)) }
				case l.key == "8conn":
					opens[l.key] = func() { a.push(newConnectionsView(a)) }
				case l.key == "9cr":
					opens[l.key] = func() { a.push(newChangesView(a, nil)) }
				case l.key == "9k8s":
					opens[l.key] = func() { a.push(newKubeView(a, nil)) }
				}
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}
