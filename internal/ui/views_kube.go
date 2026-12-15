package ui

import (
	"context"
	"fmt"
	"sort"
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
		switch {
		case r.Kind.Role == "auth":
			return "connection " + dash(r.AuthRef)
		case r.Detail != "":
			return r.Detail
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
	family := "" // "" = all, else kube.Family*
	byKey := map[string]kube.Resource{}
	lastCtx := a.kubeContext()
	scope := func(ctxName string) {
		lastCtx = ctxName
		s := pick(ctxName, "current context")
		if family != "" {
			s += " · " + familyLabel(family)
		}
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
		kubeDescribe(a, byKey[r.key], nil)
	}
	open := func() {
		r, ok := v.t.selected()
		if !ok {
			return
		}
		kubeOpen(a, byKey[r.key])
	}
	v.acts = []action{
		keyAct(tcell.KeyEnter, "enter", "Describe", describe),
		runeAct('d', "Describe", describe),
		runeAct('o', "Open in Infisical", open),
		runeAct('A', "Auth/stores/issuers", func() { showAuth = !showAuth; v.reload() }),
		runeAct('t', "Namespace flowchart (xray)", func() {
			r, ok := v.t.selected()
			if ns := byKey[r.key].Namespace; ok && ns != "" {
				a.push(newXrayView(a, ns))
				return
			}
			a.push(newXrayNamespacesView(a))
		}),
		runeAct('f', "Filter operator/ESO/cert-manager", func() {
			next := ""
			for i, f := range kube.Families {
				if f == family {
					if i+1 < len(kube.Families) {
						next = kube.Families[i+1]
					}
					break
				}
			}
			if family == "" {
				next = kube.Families[0]
			}
			family = next
			scope(lastCtx)
			v.reload()
		}),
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
				if !showAuth && x.Kind.Infra() {
					continue
				}
				if family != "" && x.Kind.FamilyName() != family {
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
				case x.Cert != nil && !x.Cert.NotAfter.IsZero():
					last = "expires in " + until(x.Cert.NotAfter)
					if x.Cert.NotAfter.Before(time.Now()) {
						last = "expired " + age(x.Cert.NotAfter) + " ago"
					}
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
					x.Status, x.Kind.Short, dash(x.Namespace), x.Name, sourcesCell(x) + templateMark(x),
					last, dash(oneLine(msg, 0)),
				}})
			}
			v.t.setRows(rows)
			parts := []string{fmt.Sprintf("%d resource(s), %d failing", len(rows), failing)}
			if deprecated > 0 {
				parts = append(parts, fmt.Sprintf("%d on deprecated v1alpha1 CRDs", deprecated))
			}
			var absent []string
			for _, f := range kube.Families {
				if !res.Installed(f) {
					absent = append(absent, familyLabel(f))
				}
			}
			if len(absent) > 0 && flt == nil {
				parts = append(parts, strings.Join(absent, ", ")+" not installed")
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
				parts = []string{"no Kubernetes resource uses this folder"}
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

// templateMark flags resources that render their target from a template.
func templateMark(x kube.Resource) string {
	if len(x.Templates) == 0 {
		return ""
	}
	return " → template"
}

func familyLabel(f string) string {
	switch f {
	case kube.FamilyESO:
		return "External Secrets"
	case kube.FamilyCertManager:
		return "cert-manager"
	}
	return "Infisical operator"
}

// kubeDescribe shows one Kubernetes resource with its conditions and
// templates.
func kubeDescribe(a *App, x kube.Resource, node *kube.Node) {
	iv := newInfoView(a, "describe", fmt.Sprintf("%s%s%s(%s)", tag(colTitle), x.Kind.Kind, tag(colTitleScope), tview.Escape(x.Ref())))
	var ev eventsSection
	iv.load = func() { ev.load(a, iv, [][2]string{{x.Kind.Kind, x.Name}}, x.Namespace) }
	iv.render = func() string {
		f := newFields()
		f.add("Kind", fmt.Sprintf("%s (%s/%s)", x.Kind.Kind, x.Kind.APIGroup(), pick(x.Kind.Version, "preferred version")))
		f.add("Via", familyLabel(x.Kind.FamilyName()))
		f.add("Namespace", pick(x.Namespace, "(cluster-scoped)"))
		f.add("Name", x.Name)
		f.addColored("Status", x.Status, pickColor(kubeHealthColor(x), colOK))
		if x.Message != "" {
			f.addColored("Message", x.Message, pickColor(kubeHealthColor(x), colInfoValue))
		}
		if x.Kind.Deprecated != "" {
			f.addColored("Deprecated", "migrate to "+x.Kind.Deprecated+" (v1beta1); see the operator's migration guide", colWarn)
		}
		for i, v := range x.Via {
			label := "Store"
			switch {
			case x.Kind.Role == "cert":
				label = "Issuer"
			case strings.HasPrefix(v, "Secret "):
				label = "Reads"
			}
			if i > 0 {
				label = ""
			}
			f.add(label, v)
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
		if x.Detail != "" {
			f.add(pick(map[bool]string{true: "Infisical"}[len(x.Sources) == 0], "Detail"), x.Detail)
		}
		for i, k := range x.Keys {
			label := "Remote keys"
			if i > 0 {
				label = ""
			}
			f.add(label, k)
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
		switch {
		case x.Kind.Infra() || x.Cert != nil:
		case x.LastSync.IsZero():
			f.add("Last sync", "not recorded by this CRD version")
		default:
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
		if c := x.Cert; c != nil {
			if c.CommonName != "" {
				f.add("Common name", c.CommonName)
			}
			if len(c.DNSNames) > 0 {
				f.add("DNS names", strings.Join(c.DNSNames, ", "))
			}
			if !c.NotBefore.IsZero() {
				f.add("Not before", fmtTime(c.NotBefore))
			}
			if !c.NotAfter.IsZero() {
				f.addColored("Not after", fmtTime(c.NotAfter)+"  ("+until(c.NotAfter)+")", pickColor(kubeHealthColor(x), colInfoValue))
			}
			if !c.Renewal.IsZero() {
				f.add("Renewal", fmtTime(c.Renewal)+"  ("+until(c.Renewal)+")")
			}
		}
		if x.Lease != nil {
			f.add("Lease", x.Lease.ID)
			f.add("Lease expires", fmtTime(x.Lease.Expires)+"  ("+until(x.Lease.Expires)+")")
			if !x.Lease.Renewed.IsZero() {
				f.add("Lease renewed", fmtTime(x.Lease.Renewed))
			}
		}
		for _, t := range x.Templates {
			f.section("Template")
			f.add("Renders", t.Target)
			eng := "engine " + t.Engine
			if t.Type != "" {
				eng += ", type " + t.Type
			}
			if t.MergePolicy != "" {
				eng += ", merge " + t.MergePolicy
			}
			if t.IncludeAll {
				eng += ", plus every fetched key"
			}
			f.add("Engine", eng)
			f.add("Uses", dash(strings.Join(t.Vars, ", ")))
			for i, src := range t.From {
				f.add(map[bool]string{true: "From"}[i == 0], src)
			}
			keys := make([]string, 0, len(t.Data))
			for k := range t.Data {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				lines := strings.Split(strings.TrimRight(t.Data[k], "\n"), "\n")
				f.raw(tag(colInfoLabel) + tview.Escape(k) + ":")
				for _, l := range lines {
					f.raw("  " + tag(colInfoValue) + tview.Escape(l))
				}
			}
			if t.Raw != "" {
				f.raw(tag(colInfoLabel) + "(rendered as YAML):")
				for _, l := range strings.Split(strings.TrimRight(t.Raw, "\n"), "\n") {
					f.raw("  " + tag(colInfoValue) + tview.Escape(l))
				}
			}
		}
		problemLines(f, node)
		ev.render(f)
		f.section("Object")
		if x.Observed > 0 {
			f.add("Generation", fmt.Sprintf("%d (observed %d)", x.Generation, x.Observed))
		} else if x.Generation > 0 {
			f.add("Generation", fmt.Sprint(x.Generation))
		}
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
		f.raw("\n" + tag(colDim) + "infi9 only runs `kubectl get` on these resources and on pods, workloads, Ingresses and events (references and metadata only); it never reads Secret or ConfigMap contents.")
		return f.String()
	}
	a.push(iv)
}

// kubeOpen opens the resource's Infisical folder (or dynamic secret).
func kubeOpen(a *App, x kube.Resource) {
	if len(x.Sources) == 0 {
		a.flash(colFlashInfo, "this resource has no Infisical project folder to open")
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
