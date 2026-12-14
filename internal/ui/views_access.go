package ui

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/rivo/tview"
)

// ---- project access: users, groups, machine identities ----

func roleList(roles []infisical.RoleRef) (string, time.Time) {
	var names []string
	var tempEnd time.Time
	for _, r := range roles {
		n := r.Name()
		if r.IsTemporary {
			n += "*"
			if tempEnd.IsZero() || (!r.TemporaryAccessEndTime.IsZero() && r.TemporaryAccessEndTime.Before(tempEnd)) {
				tempEnd = r.TemporaryAccessEndTime
			}
		}
		names = append(names, n)
	}
	return strings.Join(names, ","), tempEnd
}

func newMembersView(a *App, p infisical.Project) *tableView {
	v := newTableView(a, "access", "Access")
	v.t.setScope(p.Name)
	v.t.setColumns(column{name: "KIND"}, column{name: "NAME"}, column{name: "EMAIL/SLUG"}, column{name: "ROLES"},
		column{name: "TEMP UNTIL", right: true}, column{name: "AUTH METHODS", expand: 1}, column{name: "AGE", right: true})
	members := map[string]infisical.Member{}
	v.acts = []action{
		runeAct('r', "Roles", func() { a.push(newRolesView(a, p)) }),
		keyAct(tcell.KeyEnter, "enter", "Client secrets", func() {
			r, ok := v.t.selected()
			if !ok {
				return
			}
			m := members[r.key]
			if m.Kind != "identity" {
				a.flash(colFlashInfo, "client secrets belong to machine identities")
				return
			}
			a.push(newClientSecretsView(a, infisical.OrgIdentity{ID: m.ID, Name: m.Name, AuthMethods: m.AuthMethods}))
		}),
	}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		list, err := api.ListProjectMembers(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		return func() {
			rank := map[string]int{"user": 0, "group": 1, "identity": 2}
			sort.SliceStable(list, func(i, j int) bool {
				if rank[list[i].Kind] != rank[list[j].Kind] {
					return rank[list[i].Kind] < rank[list[j].Kind]
				}
				return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name)
			})
			rows := make([]row, 0, len(list))
			for _, m := range list {
				key := m.Kind + ":" + m.ID
				members[key] = m
				roles, temp := roleList(m.Roles)
				tempS, color := "-", tcell.Color(0)
				if !temp.IsZero() {
					tempS, color = until(temp), colWarn
				}
				if m.Kind == "group" {
					color = colFolder
				}
				rows = append(rows, row{key: key, color: color, cells: []string{
					m.Kind, dash(m.Name), dash(m.Email), dash(roles), tempS, dash(strings.Join(m.AuthMethods, ",")), age(m.CreatedAt),
				}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

func newRolesView(a *App, p infisical.Project) *tableView {
	v := newTableView(a, "roles", "Roles")
	v.t.setScope(p.Name)
	v.t.setColumns(column{name: "SLUG"}, column{name: "NAME"}, column{name: "DESCRIPTION", expand: 1, max: 70}, column{name: "AGE", right: true})
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		list, err := api.ListProjectRoles(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		return func() {
			rows := make([]row, 0, len(list))
			for _, r := range list {
				rows = append(rows, row{key: r.ID, cells: []string{r.Slug, r.Name, oneLine(r.Description, 0), age(r.CreatedAt)}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

// ---- organization machine identities ----

func newIdentitiesView(a *App) *tableView {
	v := newTableView(a, "identities", "Identities")
	v.t.setScope("organization")
	v.t.setColumns(column{name: "NAME"}, column{name: "ORG ROLE"}, column{name: "AUTH METHODS"}, column{name: "LAST LOGIN", right: true},
		column{name: "VIA"}, column{name: "ID", expand: 1}, column{name: "AGE", right: true})
	ids := map[string]infisical.OrgIdentity{}
	v.acts = []action{keyAct(tcell.KeyEnter, "enter", "Client secrets", func() {
		if r, ok := v.t.selected(); ok {
			a.push(newClientSecretsView(a, ids[r.key]))
		}
	})}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		if a.who.OrgID == "" {
			return nil, fmt.Errorf("organization unknown for this login; cannot list identities")
		}
		list, err := api.ListOrgIdentities(ctx, a.who.OrgID)
		if err != nil {
			return nil, err
		}
		return func() {
			sort.Slice(list, func(i, j int) bool { return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name) })
			rows := make([]row, 0, len(list))
			for _, id := range list {
				ids[id.ID] = id
				color := tcell.Color(0)
				if id.LastLoginTime.IsZero() || time.Since(id.LastLoginTime) > 90*24*time.Hour {
					color = colDim // unused for 90 days: candidate for cleanup
				}
				rows = append(rows, row{key: id.ID, color: color, cells: []string{
					id.Name, dash(id.Role), dash(strings.Join(id.AuthMethods, ",")), sinceOrNever(id.LastLoginTime),
					dash(id.LastLoginMethod), id.ID, age(id.CreatedAt),
				}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

func newClientSecretsView(a *App, id infisical.OrgIdentity) *tableView {
	v := newTableView(a, "client-secrets", "ClientSecrets")
	v.t.setScope(id.Name)
	v.t.setColumns(column{name: "PREFIX"}, column{name: "DESCRIPTION", expand: 1}, column{name: "USES", right: true},
		column{name: "EXPIRES", right: true}, column{name: "STATE"}, column{name: "AGE", right: true})
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		if len(id.AuthMethods) > 0 && !contains(id.AuthMethods, "universal-auth") {
			return func() {
				v.t.setRows(nil)
				a.flash(colFlashInfo, id.Name+" does not use universal auth, so it has no client secrets")
			}, nil
		}
		list, err := api.ListClientSecrets(ctx, id.ID)
		if err != nil {
			return nil, err
		}
		return func() {
			sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.After(list[j].CreatedAt) })
			rows := make([]row, 0, len(list))
			for _, s := range list {
				uses := strconv.Itoa(s.NumUses)
				if s.NumUsesLimit > 0 {
					uses += "/" + strconv.Itoa(s.NumUsesLimit)
				}
				exp := "never"
				state, color := "active", tcell.Color(0)
				if e := s.ExpiresAt(); !e.IsZero() {
					exp = until(e)
					switch {
					case time.Until(e) < 0:
						state, color = "expired", colErr
					case time.Until(e) < 30*24*time.Hour:
						color = colWarn
					}
				}
				if s.NumUsesLimit > 0 && s.NumUses >= s.NumUsesLimit*9/10 {
					color = colWarn
				}
				if s.Revoked {
					state, color = "revoked", colDim
				}
				rows = append(rows, row{key: s.ID, color: color, cells: []string{
					s.Prefix + "…", dash(s.Description), uses, exp, state, age(s.CreatedAt),
				}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

// ---- KMS ----

func newKMSKeysView(a *App, p infisical.Project) *tableView {
	v := newTableView(a, "keys", "Keys")
	v.t.setScope(p.Name)
	v.t.setColumns(column{name: "NAME"}, column{name: "USAGE"}, column{name: "ALGORITHM"}, column{name: "VERSION", right: true},
		column{name: "STATE"}, column{name: "FLAGS"}, column{name: "DESCRIPTION", expand: 1, max: 60}, column{name: "AGE", right: true})
	v.onShow = func() { pr := p; a.setScope(&pr, "", "") }
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		list, err := api.ListKMSKeys(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		return func() {
			sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
			rows := make([]row, 0, len(list))
			for _, k := range list {
				state, color := "enabled", tcell.Color(0)
				if k.IsDisabled {
					state, color = "disabled", colDim
				}
				var flags []string
				if k.HasDeleteProtection {
					flags = append(flags, "delete-protected")
				}
				if k.IsExportable {
					flags = append(flags, "exportable")
				}
				rows = append(rows, row{key: k.ID, color: color, cells: []string{
					k.Name, dash(k.KeyUsage), dash(k.Algorithm), strconv.Itoa(k.Version), state, dash(strings.Join(flags, ",")), oneLine(k.Description, 0), age(k.CreatedAt),
				}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

// ---- secret scanning ----

func severityColor(sev string) tcell.Color {
	switch sev {
	case "critical", "high":
		return colErr
	case "medium":
		return colWarn
	}
	return 0
}

func newFindingsView(a *App, p infisical.Project) *tableView {
	v := newTableView(a, "findings", "Findings")
	v.t.setScope(p.Name)
	v.t.setColumns(column{name: "SEVERITY"}, column{name: "STATUS"}, column{name: "RULE"}, column{name: "REPOSITORY"},
		column{name: "LOCATION", expand: 1, max: 60}, column{name: "AUTHOR"}, column{name: "DETECTED", right: true})
	findings := map[string]infisical.ScanFinding{}
	describe := func() {
		r, ok := v.t.selected()
		if !ok {
			return
		}
		fd := findings[r.key]
		iv := newInfoView(a, "describe", fmt.Sprintf("%sFinding%s(%s)", tag(colTitle), tag(colTitleScope), tview.Escape(fd.Rule)))
		iv.render = func() string {
			f := newFields()
			f.add("Rule", fd.Rule)
			f.addColored("Severity", fd.Severity, pickColor(severityColor(fd.Severity), colInfoValue))
			f.add("Status", fd.Status)
			f.add("Data source", fd.DataSourceName+" ("+fd.DataSourceType+")")
			f.add("Repository", dash(fd.ResourceName))
			if d := fd.Details; d != nil {
				f.add("File", fmt.Sprintf("%s:%d", d.File, d.StartLine))
				f.add("Commit", dash(d.Commit))
				f.add("Author", strings.TrimSpace(d.Author+" "+d.Email))
				f.add("Commit message", oneLine(d.Message, 0))
				f.add("Link", dash(d.Link))
			}
			if fd.TriageComment != "" {
				f.add("Triage comment", fd.TriageComment)
			}
			f.add("First seen", fmtTime(fd.CreatedAt))
			f.add("Last detected", fmtTime(fd.LastDetectedAt))
			f.raw("\n" + tag(colDim) + "The leaked secret itself is not shown. Triage findings in the Infisical web app.")
			return f.String()
		}
		a.push(iv)
	}
	v.acts = []action{
		keyAct(tcell.KeyEnter, "enter", "Describe", describe),
		runeAct('D', "Data sources", func() { a.push(newDataSourcesView(a, p)) }),
	}
	v.onShow = func() { pr := p; a.setScope(&pr, "", "") }
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		list, err := api.ListScanFindings(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		return func() {
			sevRank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}
			sort.SliceStable(list, func(i, j int) bool {
				oi, oj := list[i].Status == "unresolved", list[j].Status == "unresolved"
				if oi != oj {
					return oi
				}
				if sevRank[list[i].Severity] != sevRank[list[j].Severity] {
					return sevRank[list[i].Severity] < sevRank[list[j].Severity]
				}
				return list[i].LastDetectedAt.After(list[j].LastDetectedAt)
			})
			rows := make([]row, 0, len(list))
			for _, fd := range list {
				findings[fd.ID] = fd
				color := severityColor(fd.Severity)
				if fd.Status != "unresolved" {
					color = colDim
				}
				loc, author := "-", "-"
				if d := fd.Details; d != nil {
					loc = fmt.Sprintf("%s:%d", d.File, d.StartLine)
					author = dash(d.Author)
				}
				rows = append(rows, row{key: fd.ID, color: color, cells: []string{
					dash(fd.Severity), dash(fd.Status), fd.Rule, dash(fd.ResourceName), loc, author, sinceOrNever(fd.LastDetectedAt),
				}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

func newDataSourcesView(a *App, p infisical.Project) *tableView {
	v := newTableView(a, "data-sources", "DataSources")
	v.t.setScope(p.Name)
	v.t.setColumns(column{name: "NAME"}, column{name: "TYPE"}, column{name: "STATE"}, column{name: "AUTO SCAN"}, column{name: "ID", expand: 1}, column{name: "AGE", right: true})
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		list, err := api.ListScanDataSources(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		return func() {
			rows := make([]row, 0, len(list))
			for _, d := range list {
				state, color := "connected", tcell.Color(0)
				if d.IsDisconnected {
					state, color = "disconnected", colErr
				}
				rows = append(rows, row{key: d.ID, color: color, cells: []string{d.Name, d.Type, state, yesNo(d.IsAutoScan), d.ID, age(d.CreatedAt)}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

// ---- PAM approvals (the one write) ----

func newApprovalsView(a *App, p infisical.Project) *tableView {
	v := newTableView(a, "approvals", "Approvals")
	v.t.setScope("waiting for you")
	v.t.setColumns(column{name: "REQUESTER"}, column{name: "ACCOUNT"}, column{name: "FOLDER"}, column{name: "TYPE"},
		column{name: "DURATION", right: true}, column{name: "REASON", expand: 1, max: 60}, column{name: "EXPIRES", right: true}, column{name: "AGE", right: true})
	reqs := map[string]infisical.PamAccessRequest{}
	decide := func(approve bool) {
		r, ok := v.t.selected()
		if !ok {
			return
		}
		req := reqs[r.key]
		if a.readOnly() {
			a.flash(colWarn, "this context is read-only: approvals are disabled")
			return
		}
		w, ok := infisical.AsWriter(a.api)
		if !ok {
			a.flash(colErr, "approvals are not available for this connection")
			return
		}
		verb := "Reject"
		if approve {
			verb = "Approve"
		}
		label := fmt.Sprintf("%s %s → %s? Comment (enter sends, esc cancels): ", verb, req.RequesterName, req.AccountName)
		a.prompt.ask(label, "", func(comment string) {
			a.load(func(ctx context.Context, api infisical.API) (func(), error) {
				return nil, w.DecidePamAccessRequest(ctx, req.ID, approve, comment)
			}, func(err error) {
				if err == nil {
					a.flash(colOK, fmt.Sprintf("%sd %s's request for %s", strings.ToLower(verb), req.RequesterName, req.AccountName))
					v.reload()
				}
			})
		})
	}
	v.acts = []action{
		runeAct('a', "Approve", func() { decide(true) }),
		runeAct('r', "Reject", func() { decide(false) }),
	}
	v.onShow = func() { pr := p; a.setScope(&pr, "", "") }
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		list, err := api.ListPamApprovals(ctx)
		if err != nil {
			var ae *infisical.APIError
			if errors.As(err, &ae) && (ae.Status == 401 || ae.Status == 403) && a.who.Kind != "user" {
				return nil, fmt.Errorf("approvals need a user login: use a context with auth.method infisical-cli (%w)", err)
			}
			return nil, err
		}
		return func() {
			sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.Before(list[j].CreatedAt) })
			rows := make([]row, 0, len(list))
			for _, r := range list {
				reqs[r.ID] = r
				color := tcell.Color(0)
				if r.IsBreakGlass {
					color = colErr
				}
				rows = append(rows, row{key: r.ID, color: color, cells: []string{
					r.RequesterName, dash(r.AccountName), dash(r.FolderName), dash(r.AccountType), dash(r.RequestData.Duration),
					oneLine(r.Justification, 0), until(r.ExpiresAt), age(r.CreatedAt),
				}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}
