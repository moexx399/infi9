package ui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/moexx399/infi9/internal/kube"
	"github.com/rivo/tview"
)

// kubeFilter narrows the Kubernetes view to resources using one folder.
type kubeFilter struct {
	project infisical.Project
	env     string
	path    string
}

func kubeHealthColor(r kube.Resource) tcell.Color {
	switch r.Health {
	case kube.Failing:
		return colErr
	case kube.Pending:
		return colWarn
	}
	if r.Kind.Deprecated != "" {
		return colDim
	}
	return 0
}

func sourcesCell(r kube.Resource) string {
	if len(r.Sources) == 0 {
		if r.Kind.Role == "auth" {
			return "connection " + dash(r.AuthRef)
		}
		return dash(r.Address)
	}
	var out []string
	for _, s := range r.Sources {
		out = append(out, s.String())
	}
	return strings.Join(out, "; ")
}

func newKubeView(a *App, flt *kubeFilter) *tableView {
	v := newTableView(a, "k8s", "Kubernetes")
	showAuth := flt == nil
	byKey := map[string]kube.Resource{}
	scope := func(ctxName string) {
		s := pick(ctxName, "current context")
		if flt != nil {
			s += fmt.Sprintf(" → %s %s:%s", flt.project.Name, flt.env, flt.path)
		}
		v.t.setScope(s)
	}
	scope(a.kubeContext())
	v.t.setColumns(column{name: "STATUS"}, column{name: "KIND"}, column{name: "NAMESPACE"}, column{name: "NAME"},
		column{name: "INFISICAL", max: 32},
		column{name: "LAST SYNC", right: true}, column{name: "MESSAGE", expand: 1, max: 70})
	describe := func() {
		r, ok := v.t.selected()
		if !ok {
			return
		}
		x := byKey[r.key]
		iv := newInfoView(a, "describe", fmt.Sprintf("%s%s%s(%s)", tag(colTitle), x.Kind.Kind, tag(colTitleScope), tview.Escape(x.Ref())))
		iv.render = func() string {
			f := newFields()
			f.add("Kind", fmt.Sprintf("%s (%s/%s)", x.Kind.Kind, kube.Group, x.Kind.Version))
			f.add("Namespace", x.Namespace)
			f.add("Name", x.Name)
			f.addColored("Status", x.Status, pickColor(kubeHealthColor(x), colOK))
			if x.Message != "" {
				f.addColored("Message", x.Message, pickColor(kubeHealthColor(x), colInfoValue))
			}
			if x.Kind.Deprecated != "" {
				f.addColored("Deprecated", "migrate to "+x.Kind.Deprecated+" (v1beta1); see the operator's migration guide", colWarn)
			}
			for i, s := range x.Sources {
				label := "Infisical"
				if x.Kind.Role == "push" {
					label = "Pushes to"
				}
				if i > 0 {
					label = ""
				}
				f.add(label, s.String())
			}
			for i, t := range x.Targets {
				label := "Targets"
				if i > 0 {
					label = ""
				}
				f.add(label, t)
			}
			if x.AuthRef != "" {
				label := "Auth"
				if x.Kind.Role == "auth" {
					label = "Connection"
				}
				f.add(label, x.AuthRef)
			}
			f.add("Auth method", dash(x.Auth))
			if x.Address != "" {
				f.add("Host", x.Address)
			}
			if x.Refresh > 0 {
				f.add("Refresh", x.Refresh.String()+map[bool]string{true: " + instant updates"}[x.Instant])
			}
			if x.LastSync.IsZero() {
				f.add("Last sync", "not recorded by this CRD version")
			} else {
				f.add("Last sync", fmtTime(x.LastSync)+"  ("+age(x.LastSync)+" ago)")
			}
			if !x.Since.IsZero() {
				f.add("In this state", "since "+fmtTime(x.Since))
			}
			if x.Affected != "" {
				f.add("Redeploys", x.Affected)
			}
			if x.Managed > 0 {
				f.add("Managed keys", fmt.Sprint(x.Managed))
			}
			if x.Lease != nil {
				f.add("Lease", x.Lease.ID)
				f.add("Lease expires", fmtTime(x.Lease.Expires)+"  ("+until(x.Lease.Expires)+")")
				if !x.Lease.Renewed.IsZero() {
					f.add("Lease renewed", fmtTime(x.Lease.Renewed))
				}
			}
			f.add("Generation", fmt.Sprintf("%d (observed %d)", x.Generation, x.Observed))
			f.add("Created", fmtTime(x.Created))
			f.section("Conditions")
			for _, c := range x.Conds {
				col := colOK
				if kube.ConditionFailed(x.Kind, c) {
					col = colErr
				}
				f.raw(fmt.Sprintf("%s%-5s %s%s %s%s %s", tag(col), c.Status, tag(colInfoLabel), tview.Escape(strings.TrimPrefix(c.Type, kube.Group+"/")),
					tag(colDim), age(c.LastTransitionTime)+" ago", tag(colInfoValue)+tview.Escape(oneLine(c.Message, 100))))
			}
			f.raw("\n" + tag(colDim) + "infi9 only runs `kubectl get` on secrets.infisical.com resources; it never reads Kubernetes Secrets.")
			return f.String()
		}
		a.push(iv)
	}
	open := func() {
		r, ok := v.t.selected()
		if !ok {
			return
		}
		x := byKey[r.key]
		if len(x.Sources) == 0 {
			a.flash(colFlashInfo, "this resource has no Infisical source")
			return
		}
		src := x.Sources[0]
		a.load(func(ctx context.Context, api infisical.API) (func(), error) {
			ps, err := api.ListProjects(a.cacheCtx(ctx, nil))
			if err != nil {
				return nil, err
			}
			for _, p := range ps {
				if (src.ProjectID != "" && p.ID == src.ProjectID) || (src.ProjectSlug != "" && p.Slug == src.ProjectSlug) {
					return func() {
						pr := p
						a.project = &pr
						if src.Name != "" {
							a.push(newDynamicView(a, p, src.Env, pick(src.Path, "/")))
							return
						}
						a.push(newSecretsView(a, p, src.Env, pick(src.Path, "/")))
					}, nil
				}
			}
			return nil, fmt.Errorf("project %s is not visible to %s in this Infisical context", pick(src.ProjectSlug, src.ProjectID), a.ctx.Name)
		}, nil)
	}
	v.acts = []action{
		keyAct(tcell.KeyEnter, "enter", "Describe", describe),
		runeAct('d', "Describe", describe),
		runeAct('o', "Open in Infisical", open),
		runeAct('A', "Auth/connections", func() { showAuth = !showAuth; v.reload() }),
	}
	v.fetch = func(ctx context.Context, _ infisical.API) (func(), error) {
		l := a.opts.Kube
		if l == nil {
			return nil, fmt.Errorf("kubernetes is not configured")
		}
		res, err := kube.Fetch(ctx, l, time.Now())
		if err != nil {
			return nil, err
		}
		return func() {
			scope(res.Context)
			var rows []row
			var failing, deprecated int
			for _, x := range res.Resources {
				if !showAuth && (x.Kind.Role == "auth" || x.Kind.Role == "connection") {
					continue
				}
				if flt != nil {
					match := false
					for _, s := range x.Sources {
						if s.Matches(flt.project.ID, flt.project.Slug, flt.env, flt.path) {
							match = true
						}
					}
					if !match {
						continue
					}
				}
				byKey[x.Key()] = x
				if x.Health == kube.Failing {
					failing++
				}
				if x.Kind.Deprecated != "" {
					deprecated++
				}
				last := "-"
				switch {
				case !x.LastSync.IsZero():
					last = age(x.LastSync) + " ago"
				case !x.Since.IsZero():
					last = "since " + age(x.Since)
				}
				if x.Lease != nil && !x.Lease.Expires.IsZero() {
					last += " (lease " + until(x.Lease.Expires) + ")"
				}
				msg := x.Message
				if x.Kind.Deprecated != "" && x.Health == kube.Healthy {
					msg = "deprecated: migrate to " + x.Kind.Deprecated
				}
				rows = append(rows, row{key: x.Key(), color: kubeHealthColor(x), cells: []string{
					x.Status, x.Kind.Short, x.Namespace, x.Name, sourcesCell(x),
					last, dash(oneLine(msg, 0)),
				}})
			}
			v.t.setRows(rows)
			parts := []string{fmt.Sprintf("%d resource(s), %d failing", len(rows), failing)}
			if deprecated > 0 {
				parts = append(parts, fmt.Sprintf("%d on deprecated v1alpha1 CRDs", deprecated))
			}
			if len(res.Errors) > 0 {
				var ks []string
				for k := range res.Errors {
					ks = append(ks, k)
				}
				parts = append(parts, "could not read "+strings.Join(ks, ", "))
			}
			c := colOK
			if failing > 0 || len(res.Errors) > 0 {
				c = colWarn
			}
			if len(rows) == 0 && flt != nil {
				parts = []string{"no operator resource syncs this folder"}
				c = colFlashInfo
			}
			a.flash(c, strings.Join(parts, "; "))
		}, nil
	}
	return v
}

func (a *App) kubeContext() string {
	if a.opts.Kube == nil {
		return ""
	}
	return a.opts.Kube.Context()
}
