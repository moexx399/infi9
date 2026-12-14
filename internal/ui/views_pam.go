package ui

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/rivo/tview"
)

// ---- PAM accounts ----

type pamAccountsView struct {
	*tableView
	project  infisical.Project
	folderID string
	accounts map[string]infisical.PamAccount
}

func newPamAccountsView(a *App, p infisical.Project, folderID, folderName string) *pamAccountsView {
	v := &pamAccountsView{tableView: newTableView(a, "accounts", "Accounts"), project: p, folderID: folderID}
	scope := "all folders"
	if folderName != "" {
		scope = folderName
		v.name = folderName
	}
	v.t.setScope(scope)
	v.t.setColumns(column{name: "NAME"}, column{name: "TYPE"}, column{name: "FOLDER"}, column{name: "TEMPLATE"},
		column{name: "LAUNCH"}, column{name: "HEALTH"}, column{name: "GUARDS"}, column{name: "DESCRIPTION", expand: 1, max: 40},
		column{name: "AGE", right: true})
	v.acts = []action{
		keyAct(tcell.KeyEnter, "enter", "Describe", v.describe),
		runeAct('d', "Describe", v.describe),
		runeAct('s', "Start session", func() {
			if acc, ok := v.current(); ok {
				a.startPamSession(v.project, acc)
			}
		}),
		runeAct('f', "Folders", func() { a.push(newPamFoldersView(a, v.project)) }),
		runeAct('S', "Sessions", func() { a.push(newPamSessionsView(a, v.project, "")) }),
		runeAct('A', "Approvals", func() { a.push(newApprovalsView(a, v.project)) }),
		runeAct('h', "Account history", func() {
			if acc, ok := v.current(); ok {
				a.push(newPamSessionsView(a, v.project, acc.Name))
			}
		}),
	}
	v.onShow = func() {
		proj := v.project
		a.setScope(&proj, "", "")
	}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		list, err := api.ListPamAccounts(ctx, v.folderID)
		if err != nil {
			return nil, err
		}
		return func() {
			sort.Slice(list, func(i, j int) bool {
				if list[i].FolderName != list[j].FolderName {
					return list[i].FolderName < list[j].FolderName
				}
				return list[i].Name < list[j].Name
			})
			v.accounts = map[string]infisical.PamAccount{}
			rows := make([]row, 0, len(list))
			for _, acc := range list {
				v.accounts[acc.ID] = acc
				launch, color := "ready", tcell.Color(0)
				if !acc.IsAccessible {
					launch, color = "blocked", colErr
					if len(acc.AccessibilityIssues) > 0 {
						launch += ": " + strings.Join(acc.AccessibilityIssues, ",")
					}
				} else if acc.IsStale || len(acc.Warnings) > 0 {
					color = colWarn
				}
				health := "-"
				if acc.HeartbeatEnabled || acc.HeartbeatStatus != "" {
					health = dash(acc.HeartbeatStatus)
					if acc.HeartbeatStatus == "unhealthy" && color == 0 {
						color = colWarn
					}
				}
				rows = append(rows, row{key: acc.ID, color: color, cells: []string{
					acc.Name, dash(acc.AccountType), dash(acc.FolderName), dash(acc.TemplateName), launch, health,
					guards(acc), oneLine(acc.Description, 0), age(acc.CreatedAt),
				}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

// guards summarises what stands between a user and a session.
func guards(a infisical.PamAccount) string {
	var g []string
	if a.RequiresApproval {
		g = append(g, "approval")
	}
	if a.RequireMFA {
		g = append(g, "mfa")
	}
	if a.RequireReason {
		g = append(g, "reason")
	}
	if a.RequireDevice {
		g = append(g, "device")
	}
	return dash(strings.Join(g, ","))
}

func (v *pamAccountsView) current() (infisical.PamAccount, bool) {
	r, ok := v.t.selected()
	if !ok {
		return infisical.PamAccount{}, false
	}
	acc, ok := v.accounts[r.key]
	return acc, ok
}

func (v *pamAccountsView) describe() {
	acc, ok := v.current()
	if !ok {
		return
	}
	iv := newInfoView(v.a, "describe", fmt.Sprintf("%sDescribe%s(%s)", tag(colTitle), tag(colTitleScope), tview.Escape(acc.Name)))
	iv.acts = []action{
		runeAct('s', "Start session", func() { v.a.startPamSession(v.project, acc) }),
		runeAct('h', "Account history", func() { v.a.push(newPamSessionsView(v.a, v.project, acc.Name)) }),
	}
	iv.render = func() string {
		f := newFields()
		f.add("Name", acc.Name)
		if acc.Description != "" {
			f.add("Description", acc.Description)
		}
		f.add("Type", dash(acc.AccountType))
		f.add("Folder", dash(acc.FolderName))
		f.add("Template", dash(acc.TemplateName))
		if acc.IsAccessible {
			f.addColored("Launch", "ready", colOK)
		} else {
			f.addColored("Launch", "blocked: "+dash(strings.Join(acc.AccessibilityIssues, ", ")), colErr)
		}
		if len(acc.Warnings) > 0 {
			f.addColored("Warnings", strings.Join(acc.Warnings, ", "), colWarn)
		}
		if acc.IsStale {
			f.addColored("Stale", "the latest discovery scan no longer found this account", colWarn)
		}
		hb := "off"
		if acc.HeartbeatEnabled {
			hb = "on, last result: " + dash(acc.HeartbeatStatus)
		}
		f.add("Health checks", hb)
		f.add("Needs approval", yesNo(acc.RequiresApproval))
		f.add("Needs MFA", yesNo(acc.RequireMFA))
		f.add("Needs reason", yesNo(acc.RequireReason))
		f.add("Device check", yesNo(acc.RequireDevice))
		if acc.AccessStatus != "" {
			f.add("Your access", acc.AccessStatus)
		}
		if !acc.GrantExpiresAt.IsZero() {
			f.add("Grant expires", fmtTime(acc.GrantExpiresAt))
		}
		f.add("Created", fmtTime(acc.CreatedAt))
		f.add("Updated", fmtTime(acc.UpdatedAt))
		f.add("ID", acc.ID)
		f.raw("\n" + tag(colDim) + "Credentials are not shown: infi9 never requests them.")
		return f.String()
	}
	v.a.push(iv)
}

// ---- PAM folders ----

func newPamFoldersView(a *App, p infisical.Project) *tableView {
	v := newTableView(a, "folders", "Folders")
	v.t.setScope(p.Name)
	v.t.setColumns(column{name: "NAME"}, column{name: "ACCOUNTS", right: true}, column{name: "DESCRIPTION", expand: 1, max: 60}, column{name: "AGE", right: true})
	folders := map[string]infisical.PamFolder{}
	v.acts = []action{keyAct(tcell.KeyEnter, "enter", "Accounts", func() {
		if r, ok := v.t.selected(); ok {
			f := folders[r.key]
			a.push(newPamAccountsView(a, p, f.ID, f.Name))
		}
	})}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		list, err := api.ListPamFolders(ctx)
		if err != nil {
			return nil, err
		}
		return func() {
			sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
			rows := make([]row, 0, len(list))
			for _, f := range list {
				folders[f.ID] = f
				rows = append(rows, row{key: f.ID, color: colFolder, cells: []string{f.Name + "/", strconv.Itoa(f.AccountCount), oneLine(f.Description, 0), age(f.CreatedAt)}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

// ---- PAM sessions ----

// newPamSessionsView lists sessions; account, when set, pre-filters by name.
func newPamSessionsView(a *App, p infisical.Project, account string) *tableView {
	v := newTableView(a, "sessions", "Sessions")
	v.t.setScope(p.Name)
	v.t.setColumns(column{name: "STARTED"}, column{name: "ACCOUNT"}, column{name: "TYPE"}, column{name: "ACTOR"},
		column{name: "STATUS"}, column{name: "DURATION", right: true}, column{name: "FOLDER"}, column{name: "VIA"},
		column{name: "REASON", expand: 1, max: 40}, column{name: "IP"})
	if account != "" {
		v.t.filter = regexp.QuoteMeta(account)
	}
	sessions := map[string]infisical.PamSession{}
	describe := func() {
		r, ok := v.t.selected()
		if !ok {
			return
		}
		s := sessions[r.key]
		iv := newInfoView(a, "describe", fmt.Sprintf("%sSession%s(%s)", tag(colTitle), tag(colTitleScope), tview.Escape(s.AccountName)))
		iv.render = func() string {
			f := newFields()
			f.add("Account", s.AccountName)
			f.add("Type", dash(s.AccountType))
			f.add("Folder", dash(s.FolderName))
			if s.ResourceName != "" {
				f.add("Resource", s.ResourceName)
			}
			if s.SelectedHost != "" {
				f.add("Host", s.SelectedHost)
			}
			f.addColored("Status", dash(s.Status), sessionColor(s))
			actor := s.ActorName
			if s.ActorEmail != "" {
				actor += " <" + s.ActorEmail + ">"
			}
			f.add("Actor", dash(actor))
			f.add("Actor IP", dash(s.ActorIP))
			f.add("Access method", dash(s.AccessMethod))
			if s.GatewayName != "" {
				f.add("Gateway", s.GatewayName)
			}
			f.add("Reason", dash(s.Reason))
			f.add("Started", fmtTime(s.StartedAt))
			f.add("Ended", fmtTime(s.EndedAt))
			f.add("Expires", fmtTime(s.ExpiresAt))
			f.add("Duration", sessionDuration(s))
			f.add("ID", s.ID)
			f.raw("\n" + tag(colDim) + "Recordings are not shown in infi9; open the session in the Infisical web app.")
			return f.String()
		}
		a.push(iv)
	}
	v.acts = []action{keyAct(tcell.KeyEnter, "enter", "Describe", describe), runeAct('d', "Describe", describe)}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		list, err := api.ListPamSessions(ctx)
		if err != nil {
			return nil, err
		}
		return func() {
			sort.SliceStable(list, func(i, j int) bool { return sessionStart(list[i]).After(sessionStart(list[j])) })
			rows := make([]row, 0, len(list))
			for _, s := range list {
				sessions[s.ID] = s
				started := "n/a"
				if t := sessionStart(s); !t.IsZero() {
					started = t.Local().Format("01-02 15:04")
				}
				rows = append(rows, row{key: s.ID, color: sessionColor(s), cells: []string{
					started, s.AccountName, dash(s.AccountType), dash(s.ActorName), dash(s.Status), sessionDuration(s),
					dash(s.FolderName), dash(s.AccessMethod), oneLine(s.Reason, 0), dash(s.ActorIP),
				}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

func sessionStart(s infisical.PamSession) time.Time {
	if !s.StartedAt.IsZero() {
		return s.StartedAt
	}
	return s.CreatedAt
}

func sessionColor(s infisical.PamSession) tcell.Color {
	switch s.Status {
	case "active", "starting":
		return colOK
	case "expired", "terminated", "failed":
		return colWarn
	case "ended":
		return colDim
	}
	return 0
}

func sessionDuration(s infisical.PamSession) string {
	start := sessionStart(s)
	if start.IsZero() {
		return "-"
	}
	end := s.EndedAt
	if end.IsZero() {
		if s.Status != "active" && !s.ExpiresAt.IsZero() && s.ExpiresAt.Before(time.Now()) {
			end = s.ExpiresAt
		} else {
			end = time.Now()
		}
	}
	d := end.Sub(start)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	default:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
}
