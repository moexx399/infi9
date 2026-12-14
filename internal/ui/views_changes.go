package ui

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/rivo/tview"
)

// needsMe reports whether the current user is an approver who has not
// reviewed an open request yet.
func needsMe(r infisical.ChangeRequest, me string) bool {
	if me == "" || r.State() != "open" {
		return false
	}
	isApprover := false
	for _, ap := range r.Policy.Approvers {
		if ap.UserID == me {
			isApprover = true
		}
	}
	if !isApprover {
		return false
	}
	if r.CommitterUser != nil && r.CommitterUser.UserID == me && !r.Policy.AllowedSelfApprovals {
		return false
	}
	for _, rv := range r.Reviewers {
		if rv.UserID == me {
			return false
		}
	}
	return true
}

func opSummary(cs []infisical.ChangeCommit) string {
	var add, upd, del int
	for _, c := range cs {
		switch c.Op {
		case "create":
			add++
		case "update":
			upd++
		case "delete":
			del++
		}
	}
	var parts []string
	if add > 0 {
		parts = append(parts, fmt.Sprintf("+%d", add))
	}
	if upd > 0 {
		parts = append(parts, fmt.Sprintf("~%d", upd))
	}
	if del > 0 {
		parts = append(parts, fmt.Sprintf("-%d", del))
	}
	return strings.Join(parts, " ")
}

func approvalCell(r infisical.ChangeRequest) string {
	ok, no := r.Approvals()
	s := fmt.Sprintf("%d/%d", ok, r.Policy.Approvals)
	if no > 0 {
		s += fmt.Sprintf(" ✗%d", no)
	}
	return s
}

func asUserOnly(a *App, err error) error {
	var ae *infisical.APIError
	if errors.As(err, &ae) && (ae.Status == 401 || ae.Status == 403) && a.who.Kind != "user" {
		return fmt.Errorf("change requests need a user login: use a context with auth.method infisical-cli (%w)", err)
	}
	return err
}

type crRow struct {
	p infisical.Project
	r infisical.ChangeRequest
}

// newChangesView lists change requests for one project, or every secret
// project when p is nil.
func newChangesView(a *App, p *infisical.Project) *tableView {
	v := newTableView(a, "changes", "ChangeRequests")
	showAll := false
	scope := func() {
		s := "all projects"
		if p != nil {
			s = p.Name
		}
		if showAll {
			s += ", all"
		} else {
			s += ", open"
		}
		v.t.setScope(s)
	}
	scope()
	v.t.setColumns(column{name: "STATE"}, column{name: "YOU"}, column{name: "TITLE", expand: 1, max: 60}, column{name: "PROJECT"},
		column{name: "ENV"}, column{name: "PATH"}, column{name: "CHANGES"}, column{name: "APPROVED", right: true},
		column{name: "BY"}, column{name: "POLICY"}, column{name: "AGE", right: true})
	rows := map[string]crRow{}
	v.acts = []action{
		keyAct(tcell.KeyEnter, "enter", "Diff", func() {
			if r, ok := v.t.selected(); ok {
				x := rows[r.key]
				a.push(newChangeDiffView(a, x.p, x.r))
			}
		}),
		runeAct('s', "Open/all", func() {
			showAll = !showAll
			scope()
			v.reload()
		}),
	}
	if p != nil {
		v.onShow = func() { pr := *p; a.setScope(&pr, a.env, a.path) }
	}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		var ps []infisical.Project
		if p != nil {
			ps = []infisical.Project{*p}
		} else {
			all, err := api.ListProjects(ctx)
			if err != nil {
				return nil, err
			}
			for _, x := range all {
				if isSecretProject(x) {
					ps = append(ps, x)
				}
			}
		}
		status := "open"
		if showAll {
			status = ""
		}
		var mu sync.Mutex
		var got []crRow
		var firstErr error
		failed := forEachProject(ctx, ps, []string{infisical.ProjectSecretManager}, func(pr infisical.Project) error {
			list, err := api.ListChangeRequests(ctx, pr.ID, status)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && firstErr == nil {
				firstErr = err
			}
			for _, r := range list {
				got = append(got, crRow{pr, r})
			}
			return err
		})
		if failed == len(ps) && firstErr != nil {
			return nil, asUserOnly(a, firstErr)
		}
		return func() {
			sort.SliceStable(got, func(i, j int) bool {
				ni, nj := needsMe(got[i].r, a.who.ID), needsMe(got[j].r, a.who.ID)
				if ni != nj {
					return ni
				}
				oi, oj := got[i].r.State() == "open", got[j].r.State() == "open"
				if oi != oj {
					return oi
				}
				return got[i].r.CreatedAt.After(got[j].r.CreatedAt)
			})
			out := make([]row, 0, len(got))
			mine := 0
			for _, x := range got {
				r := x.r
				rows[r.ID] = x
				you, color := "", tcell.Color(0)
				switch {
				case needsMe(r, a.who.ID):
					you, color = "review", colWarn
					mine++
				case r.State() != "open":
					color = colDim
				}
				if _, no := r.Approvals(); no > 0 && r.State() == "open" {
					color = colErr
				}
				title := r.CommitMessage
				if title == "" {
					title = r.Slug
				}
				out = append(out, row{key: r.ID, color: color, cells: []string{
					r.State(), dash(you), oneLine(title, 0), x.p.Name, r.Environment, r.SecretPath, dash(opSummary(r.Commits)),
					approvalCell(r), r.Committer(), dash(r.Policy.Name), age(r.CreatedAt),
				}})
			}
			v.t.setRows(out)
			msg := fmt.Sprintf("%d change request(s), %d waiting for your review", len(got), mine)
			if failed > 0 {
				a.flash(colWarn, msg+fmt.Sprintf("; %d project(s) not readable", failed))
			} else {
				a.flash(colFlashInfo, msg)
			}
		}, nil
	}
	return v
}

// newChangeDiffView shows what a change request would do. Values are
// hashed by the client; v refetches them for display only while toggled on.
func newChangeDiffView(a *App, p infisical.Project, summary infisical.ChangeRequest) *tableView {
	v := newTableView(a, "diff", "Change")
	v.t.setScope(fmt.Sprintf("%s %s:%s", p.Name, summary.Environment, summary.SecretPath))
	reveal := false
	var cur infisical.ChangeRequest
	setCols := func() {
		cols := []column{{name: "OP"}, {name: "KEY"}, {name: "CHANGES", expand: 1, max: 60}, {name: "STALE"}}
		if reveal {
			cols = append(cols, column{name: "BEFORE", max: 40}, column{name: "AFTER", max: 40})
		}
		v.t.setColumns(cols...)
	}
	setCols()
	render := func() {
		out := make([]row, 0, len(cur.Commits))
		for i, c := range cur.Commits {
			var what []string
			key := c.Key
			color := tcell.Color(0)
			switch c.Op {
			case "create":
				color = colOK
				what = append(what, "new secret")
				if len(c.Tags) > 0 {
					what = append(what, "tags "+tagNames(c.Tags))
				}
			case "delete":
				color = colErr
				what = append(what, "delete")
				if key == "" && c.Base != nil {
					key = c.Base.Key
				}
			default:
				color = colWarn
				if c.Base != nil {
					if c.Base.Key != "" && c.Base.Key != c.Key {
						what = append(what, "rename from "+c.Base.Key)
					}
					switch {
					case c.ValueHidden || c.Base.ValueHidden:
						what = append(what, "value: not visible to you")
					case c.ValueChanged():
						what = append(what, "value changed")
					}
					if c.Comment != c.Base.Comment {
						what = append(what, "comment")
					}
					if tagNames(c.Tags) != tagNames(c.Base.Tags) && c.Tags != nil {
						what = append(what, "tags → "+dash(tagNames(c.Tags)))
					}
				}
				if len(what) == 0 {
					what = append(what, "no visible change")
					color = colDim
				}
			}
			if c.Rotated {
				what = append(what, "rotated secret")
			}
			stale := ""
			if c.Stale() {
				stale = fmt.Sprintf("v%d→v%d", c.Base.Version, c.Secret.Version)
			}
			cells := []string{c.Op, key, strings.Join(what, ", "), dash(stale)}
			if reveal {
				before := "-"
				if c.Base != nil && c.Op != "create" {
					before = oneLine(c.Base.Value, 0)
				}
				after := "-"
				if c.Op != "delete" {
					after = oneLine(c.Value, 0)
				}
				cells = append(cells, before, after)
			}
			out = append(out, row{key: fmt.Sprint(i), color: color, cells: cells})
		}
		v.t.setRows(out)
	}
	load := func(withValues bool) func(ctx context.Context, api infisical.API) (func(), error) {
		return func(ctx context.Context, api infisical.API) (func(), error) {
			r, err := api.GetChangeRequest(ctx, summary.ID, withValues)
			if err != nil {
				return nil, err
			}
			return func() {
				cur = r
				render()
				stale := 0
				for _, c := range r.Commits {
					if c.Stale() {
						stale++
					}
				}
				ok, no := r.Approvals()
				msg := fmt.Sprintf("%s · %s · %d/%d approvals", r.State(), opSummary(r.Commits), ok, r.Policy.Approvals)
				if no > 0 {
					msg += fmt.Sprintf(", %d rejection(s)", no)
				}
				if stale > 0 {
					msg += fmt.Sprintf(" · %d secret(s) changed since the request", stale)
				}
				a.flash(colFlashInfo, msg)
			}, nil
		}
	}
	v.fetch = load(false)
	v.onHide = func() {
		// Never keep values around once the view is left.
		if reveal {
			reveal = false
			cur = infisical.ChangeRequest{}
			setCols()
			v.fetch = load(false)
			v.loaded = false
		}
	}
	decide := func(approve bool) {
		if a.readOnly() {
			a.flash(colWarn, "this context is read-only: reviews are disabled")
			return
		}
		if summary.State() != "open" {
			a.flash(colWarn, "this change request is "+summary.State())
			return
		}
		w, ok := infisical.AsWriter(a.api)
		if !ok {
			a.flash(colErr, "reviews are not available for this connection")
			return
		}
		verb := "Reject"
		if approve {
			verb = "Approve"
		}
		a.prompt.ask(fmt.Sprintf("%s %q by %s? Comment (enter sends, esc cancels): ", verb, oneLine(pick(summary.CommitMessage, summary.Slug), 40), summary.Committer()), "", func(comment string) {
			a.load(func(ctx context.Context, api infisical.API) (func(), error) {
				return nil, w.ReviewChangeRequest(ctx, summary.ID, approve, comment)
			}, func(err error) {
				if err == nil {
					a.flash(colOK, strings.ToLower(verb)+"d. Merging stays in the Infisical web app.")
				}
			})
		})
	}
	info := func() {
		iv := newInfoView(a, "describe", fmt.Sprintf("%sChangeRequest%s(%s)", tag(colTitle), tag(colTitleScope), tview.Escape(summary.Slug)))
		iv.render = func() string {
			r := cur
			if r.ID == "" {
				r = summary
			}
			f := newFields()
			f.add("Title", dash(r.CommitMessage))
			f.add("State", r.State())
			f.add("Where", fmt.Sprintf("%s %s:%s", p.Name, r.Environment, r.SecretPath))
			f.add("Committed by", r.Committer())
			f.add("Created", fmtTime(r.CreatedAt))
			f.add("Policy", fmt.Sprintf("%s (%d approval(s) required, %s enforcement)", dash(r.Policy.Name), r.Policy.Approvals, dash(r.Policy.EnforcementLevel)))
			var approvers []string
			for _, ap := range r.Policy.Approvers {
				approvers = append(approvers, ap.Display())
			}
			f.add("Approvers", dash(strings.Join(approvers, ", ")))
			if r.BypassReason != "" {
				f.addColored("Bypass reason", r.BypassReason, colWarn)
			}
			f.section("Reviews")
			if len(r.Reviewers) == 0 {
				f.raw(tag(colDim) + "none yet")
			}
			for _, rv := range r.Reviewers {
				c := colOK
				if rv.Status == "rejected" {
					c = colErr
				}
				line := fmt.Sprintf("%s%-9s%s %s", tag(c), rv.Status, tag(colInfoValue), tview.Escape(rv.Display()))
				if rv.Comment != "" {
					line += tag(colDim) + "  " + tview.Escape(oneLine(rv.Comment, 80))
				}
				f.raw(line)
			}
			return f.String()
		}
		a.push(iv)
	}
	v.acts = []action{
		runeAct('v', "Show values", func() {
			reveal = !reveal
			setCols()
			if reveal {
				v.fetch = load(true)
				v.reload()
				return
			}
			// Drop the values right away and refetch without them.
			cur = infisical.ChangeRequest{}
			v.fetch = load(false)
			v.reload()
		}),
		runeAct('d', "Details/reviews", info),
		runeAct('a', "Approve", func() { decide(true) }),
		runeAct('r', "Reject", func() { decide(false) }),
	}
	return v
}

func tagNames(ts []infisical.Tag) string {
	var n []string
	for _, t := range ts {
		n = append(n, pick(t.Slug, t.Name))
	}
	sort.Strings(n)
	return strings.Join(n, ",")
}

// changesWaiting counts open requests waiting for the user's review across
// secret projects (pulse).
func changesWaiting(ctx context.Context, api infisical.API, ps []infisical.Project, me string) (open, mine int, err error) {
	var mu sync.Mutex
	failed := forEachProject(ctx, ps, []string{infisical.ProjectSecretManager}, func(p infisical.Project) error {
		list, e := api.ListChangeRequests(ctx, p.ID, "open")
		mu.Lock()
		defer mu.Unlock()
		if e != nil && err == nil {
			err = e
		}
		for _, r := range list {
			open++
			if needsMe(r, me) {
				mine++
			}
		}
		return e
	})
	if failed == 0 {
		err = nil
	}
	return
}
