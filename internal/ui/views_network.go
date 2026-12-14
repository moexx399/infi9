package ui

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/moexx399/infi9/internal/report"
	"github.com/rivo/tview"
)

func sevColor(s report.Severity) tcell.Color {
	switch s {
	case report.Crit:
		return colErr
	case report.Warn:
		return colWarn
	case report.Unknown:
		return colDim
	}
	return 0
}

// ---- gateways and relays ----

func newGatewaysView(a *App) *tableView {
	v := newTableView(a, "gateways", "Gateways")
	v.t.setScope("organization")
	v.t.setColumns(column{name: "STATUS"}, column{name: "KIND"}, column{name: "NAME"}, column{name: "VIA", expand: 1},
		column{name: "LAST SEEN", right: true}, column{name: "VERSION"}, column{name: "RESOURCES", right: true})
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		list, skipped, err := report.Gateways(ctx, api, time.Now())
		if err != nil {
			return nil, err
		}
		return func() {
			sort.SliceStable(list, func(i, j int) bool {
				if list[i].Severity != list[j].Severity {
					return list[i].Severity > list[j].Severity
				}
				if list[i].Kind != list[j].Kind {
					return list[i].Kind < list[j].Kind
				}
				return list[i].Name < list[j].Name
			})
			rows := make([]row, 0, len(list))
			down := 0
			for _, g := range list {
				if g.Severity == report.Crit {
					down++
				}
				count := "-"
				if g.Kind == "gateway" {
					count = strconv.Itoa(g.Count)
				}
				rows = append(rows, row{key: g.Kind + ":" + g.ID, color: sevColor(g.Severity), cells: []string{
					g.Status, g.Kind, g.Name, dash(g.Via), sinceOrNever(g.LastSeen), dash(g.Version), count,
				}})
			}
			v.t.setRows(rows)
			msg, c := fmt.Sprintf("%d gateway(s)/relay(s), %d unreachable", len(list), down), colOK
			if down > 0 {
				c = colErr
			}
			if len(skipped) > 0 {
				msg += "; not readable: " + strings.Join(skipped, ", ")
				c = colWarn
			}
			a.flash(c, msg)
		}, nil
	}
	return v
}

// ---- app connections ----

func newConnectionsView(a *App) *tableView {
	v := newTableView(a, "connections", "Connections")
	v.t.setScope("organization")
	v.t.setColumns(column{name: "STATUS"}, column{name: "NAME"}, column{name: "APP"}, column{name: "METHOD"},
		column{name: "SYNCS", right: true}, column{name: "ROTATIONS", right: true}, column{name: "GATEWAY"},
		column{name: "PROBLEM", expand: 1, max: 70}, column{name: "AGE", right: true})
	byID := map[string]report.ConnectionStatus{}
	describe := func() {
		r, ok := v.t.selected()
		if !ok {
			return
		}
		cs := byID[r.key]
		c := cs.Conn
		iv := newInfoView(a, "describe", fmt.Sprintf("%sConnection%s(%s)", tag(colTitle), tag(colTitleScope), tview.Escape(c.Name)))
		iv.render = func() string {
			f := newFields()
			f.add("Name", c.Name)
			f.addColored("Status", cs.Status, pickColor(sevColor(cs.Severity), colOK))
			f.add("App", c.App)
			f.add("Method", c.Method)
			f.add("Description", dash(c.Description))
			if c.Project != nil {
				f.add("Project", c.Project.Name)
			} else {
				f.add("Scope", "organization")
			}
			f.add("Gateway", dash(cs.Gateway))
			f.add("Platform-managed", yesNo(c.IsPlatformManagedCredentials))
			f.add("Credential rotation", yesNo(c.IsAutoRotationEnabled))
			if c.Rotation != nil {
				f.add("Rotation status", dash(c.Rotation.RotationStatus))
				f.add("Next rotation", fmtTime(c.Rotation.NextRotationAt))
				if c.Rotation.LastRotationMessage != "" {
					f.add("Rotation message", c.Rotation.LastRotationMessage)
				}
			}
			f.add("Used by syncs", fmt.Sprintf("%d (%d failing)", cs.Syncs, cs.FailingSyncs))
			f.add("Used by rotations", fmt.Sprintf("%d (%d failing)", cs.Rotations, cs.FailingRotates))
			f.add("Created", fmtTime(c.CreatedAt))
			f.add("Updated", fmtTime(c.UpdatedAt))
			if len(cs.Problems) > 0 {
				f.section("Problems")
				for _, p := range cs.Problems {
					f.raw(tag(colErr) + "• " + tview.Escape(p))
				}
			}
			f.raw("\n" + tag(colDim) + "Credentials are never read. Fix them in the Infisical web app.")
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
		list, skipped, err := report.Connections(ctx, api, ps, time.Now())
		if err != nil {
			return nil, err
		}
		return func() {
			sort.SliceStable(list, func(i, j int) bool {
				if list[i].Severity != list[j].Severity {
					return list[i].Severity > list[j].Severity
				}
				return list[i].Conn.Name < list[j].Conn.Name
			})
			rows := make([]row, 0, len(list))
			bad := 0
			for _, cs := range list {
				byID[cs.Conn.ID] = cs
				if cs.Severity > report.OK {
					bad++
				}
				nums := func(n, fail int) string {
					if n == 0 {
						return "-"
					}
					if fail > 0 {
						return fmt.Sprintf("%d (%d✗)", n, fail)
					}
					return strconv.Itoa(n)
				}
				rows = append(rows, row{key: cs.Conn.ID, color: sevColor(cs.Severity), cells: []string{
					cs.Status, cs.Conn.Name, cs.Conn.App, dash(cs.Conn.Method), nums(cs.Syncs, cs.FailingSyncs),
					nums(cs.Rotations, cs.FailingRotates), dash(cs.Gateway), dash(strings.Join(cs.Problems, "; ")), age(cs.Conn.CreatedAt),
				}})
			}
			v.t.setRows(rows)
			msg, c := fmt.Sprintf("%d connection(s), %d with problems", len(list), bad), colOK
			if bad > 0 {
				c = colWarn
			}
			if len(skipped) > 0 {
				msg += fmt.Sprintf("; usage unknown in %d project(s)", len(skipped))
			}
			a.flash(c, msg)
		}, nil
	}
	return v
}
