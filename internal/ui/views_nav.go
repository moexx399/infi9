package ui

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
)

// ---- projects ----

type projectsView struct {
	*tableView
	sel      string // project ID/slug/name to put the cursor on
	open     string // project to drill into once loaded
	openEnv  string
	openPath string
	projects map[string]infisical.Project
}

// newProjectsView lists projects with the cursor on sel (ID, slug or name).
// Set open to drill into a project once loaded.
func newProjectsView(a *App, sel string) *projectsView {
	v := &projectsView{tableView: newTableView(a, "projects", "Projects"), sel: sel}
	v.t.setColumns(column{name: "NAME"}, column{name: "TYPE"}, column{name: "SLUG"}, column{name: "ENVS", right: true},
		column{name: "DESCRIPTION", expand: 1, max: 50}, column{name: "ID"}, column{name: "AGE", right: true})
	v.acts = []action{
		keyAct(tcell.KeyEnter, "enter", "Open", v.enter),
		runeAct('t', "Tags", v.tags),
		runeAct('m', "Access", func() {
			if p, ok := v.current(); ok {
				a.push(newMembersView(a, p))
			}
		}),
	}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		var st infisical.CacheStats
		ps, err := api.ListProjects(a.cacheCtx(ctx, &st))
		if err != nil {
			return nil, err
		}
		return func() {
			v.apply(ps)
			if n := cacheNote(&st); n != "" {
				a.flash(colFlashInfo, fmt.Sprintf("%d project(s)%s", len(ps), n))
			}
		}, nil
	}
	v.onShow = func() { a.setScope(a.project, "", "") }
	v.afterLoad = v.afterLoaded
	return v
}

func (v *projectsView) apply(ps []infisical.Project) {
	// Secret projects first, then certificates, then PAM; by name within.
	rank := map[string]int{infisical.ProjectCertManager: 1, infisical.ProjectPAM: 2}
	sort.Slice(ps, func(i, j int) bool {
		if rank[ps[i].Type] != rank[ps[j].Type] {
			return rank[ps[i].Type] < rank[ps[j].Type]
		}
		return strings.ToLower(ps[i].Name) < strings.ToLower(ps[j].Name)
	})
	v.projects = map[string]infisical.Project{}
	rows := make([]row, 0, len(ps))
	for _, p := range ps {
		v.projects[p.ID] = p
		envs := "-"
		if isSecretProject(p) {
			envs = strconv.Itoa(len(p.Environments))
		}
		rows = append(rows, row{key: p.ID, cells: []string{
			p.Name, typeLabel(p.Type), p.Slug, envs, oneLine(p.Description, 0), p.ID, age(p.UpdatedAt),
		}})
	}
	v.t.setRows(rows)
}

func (v *projectsView) find(ref string) (infisical.Project, bool) {
	if p, ok := v.projects[ref]; ok {
		return p, true
	}
	for _, p := range v.projects {
		if p.Slug == ref || strings.EqualFold(p.Name, ref) {
			return p, true
		}
	}
	return infisical.Project{}, false
}

func (v *projectsView) afterLoaded() {
	if v.sel != "" {
		if p, ok := v.find(v.sel); ok {
			v.t.selectKey(p.ID)
		}
		v.sel = ""
	}
	if v.open == "" {
		return
	}
	ref := v.open
	v.open = ""
	p, ok := v.find(ref)
	if !ok {
		v.a.flash(colWarn, fmt.Sprintf("project %q not found (or not visible to this identity)", ref))
		return
	}
	v.a.project = &p
	if !isSecretProject(p) {
		v.a.push(projectHome(v.a, p))
		return
	}
	ev := newEnvsView(v.a, p, v.openEnv)
	ev.open, ev.openPath = v.openEnv, v.openPath
	v.a.push(ev)
}

func isSecretProject(p infisical.Project) bool {
	return p.Type == "" || p.Type == infisical.ProjectSecretManager
}

// projectHome is the first view of a project: environments, certificates
// or PAM accounts depending on its type.
func projectHome(a *App, p infisical.Project) view {
	switch p.Type {
	case infisical.ProjectCertManager:
		return newCertsView(a, p, certFilter{})
	case infisical.ProjectPAM:
		return newPamAccountsView(a, p, "", "")
	case infisical.ProjectKMS:
		return newKMSKeysView(a, p)
	case infisical.ProjectSecretScanning:
		return newFindingsView(a, p)
	}
	return newEnvsView(a, p, "")
}

func (v *projectsView) current() (infisical.Project, bool) {
	r, ok := v.t.selected()
	if !ok {
		return infisical.Project{}, false
	}
	p, ok := v.projects[r.key]
	return p, ok
}

func (v *projectsView) enter() {
	if p, ok := v.current(); ok {
		v.a.project = &p
		v.a.push(projectHome(v.a, p))
	}
}

func (v *projectsView) tags() {
	if p, ok := v.current(); ok {
		if !isSecretProject(p) {
			v.a.flash(colWarn, "tags belong to secret projects")
			return
		}
		v.a.project = &p
		v.a.push(newTagsView(v.a, p))
	}
}

// ---- environments ----

type envsView struct {
	*tableView
	project  infisical.Project
	sel      string
	open     string
	openPath string
}

func newEnvsView(a *App, p infisical.Project, sel string) *envsView {
	v := &envsView{tableView: newTableView(a, p.Name, "Environments"), project: p, sel: sel}
	v.t.setScope(p.Name)
	v.t.setColumns(column{name: "NAME"}, column{name: "SLUG"}, column{name: "ID", expand: 1})
	v.acts = []action{
		keyAct(tcell.KeyEnter, "enter", "Secrets", v.enter),
		runeAct('t', "Tags", func() { a.push(newTagsView(a, v.project)) }),
	}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		p, err := api.GetProject(ctx, v.project.ID)
		if err != nil {
			return nil, err
		}
		return func() {
			v.project = p
			proj := p
			v.a.setScope(&proj, "", "")
			rows := make([]row, 0, len(p.Environments))
			for _, e := range p.Environments {
				rows = append(rows, row{key: e.Slug, cells: []string{e.Name, e.Slug, e.ID}})
			}
			v.t.setRows(rows)
		}, nil
	}
	v.onShow = func() {
		proj := v.project
		a.setScope(&proj, "", "")
	}
	v.afterLoad = func() {
		if v.sel != "" {
			v.t.selectKey(v.sel)
			v.sel = ""
		}
		if v.open == "" {
			return
		}
		ref := v.open
		v.open = ""
		for _, e := range v.project.Environments {
			if e.Slug == ref || strings.EqualFold(e.Name, ref) {
				v.t.selectKey(e.Slug)
				v.a.push(newSecretsView(v.a, v.project, e.Slug, pick(v.openPath, "/")))
				return
			}
		}
		v.a.flash(colWarn, fmt.Sprintf("environment %q not found in %s", ref, v.project.Name))
	}
	return v
}

func (v *envsView) enter() {
	if r, ok := v.t.selected(); ok {
		v.a.push(newSecretsView(v.a, v.project, r.key, "/"))
	}
}

// ---- tags ----

func newTagsView(a *App, p infisical.Project) *tableView {
	v := newTableView(a, "tags", "Tags")
	v.t.setScope(p.Name)
	v.t.setColumns(column{name: "NAME"}, column{name: "SLUG"}, column{name: "COLOR"}, column{name: "ID", expand: 1}, column{name: "AGE", right: true})
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		tags, err := api.ListTags(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		return func() {
			sort.Slice(tags, func(i, j int) bool { return tags[i].Slug < tags[j].Slug })
			rows := make([]row, 0, len(tags))
			for _, t := range tags {
				name := t.Name
				if name == "" {
					name = t.Slug
				}
				rows = append(rows, row{key: t.ID, cells: []string{name, t.Slug, t.Color, t.ID, age(t.CreatedAt)}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

// ---- imports ----

func newImportsView(a *App, p infisical.Project, env, path string) *tableView {
	path = infisical.CleanPath(path)
	v := newTableView(a, "imports", "Imports")
	v.t.setScope(env + ":" + path)
	v.t.setColumns(column{name: "POS", right: true}, column{name: "ENV"}, column{name: "PATH", expand: 1},
		column{name: "KIND"}, column{name: "STATUS"}, column{name: "SOURCE PROJECT"}, column{name: "AGE", right: true})
	imports := map[string]infisical.Import{}
	v.acts = []action{keyAct(tcell.KeyEnter, "enter", "Open source", func() {
		r, ok := v.t.selected()
		if !ok {
			return
		}
		imp := imports[r.key]
		if imp.SourceProjectName != "" && imp.SourceProjectName != p.Name {
			a.flash(colWarn, fmt.Sprintf("import comes from another project (%s)", imp.SourceProjectName))
			return
		}
		a.push(newSecretsView(a, p, imp.ImportEnv.Slug, imp.ImportPath))
	})}
	v.onShow = func() {
		proj := p
		a.setScope(&proj, env, path)
	}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		imps, err := api.ListImports(ctx, p.ID, env, path)
		if err != nil {
			return nil, err
		}
		return func() {
			sort.Slice(imps, func(i, j int) bool { return imps[i].Position < imps[j].Position })
			rows := make([]row, 0, len(imps))
			for _, im := range imps {
				imports[im.ID] = im
				kind, status := "import", ""
				if im.IsReplication {
					kind, status = "replication", im.ReplicationStatus
				}
				rows = append(rows, row{key: im.ID, cells: []string{
					strconv.Itoa(im.Position), im.ImportEnv.Slug, im.ImportPath, kind, status, im.SourceProjectName, age(im.CreatedAt),
				}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

// ---- contexts ----

func newContextsView(a *App) *tableView {
	v := newTableView(a, "contexts", "Contexts")
	v.t.setColumns(column{name: "NAME"}, column{name: "HOST", expand: 1}, column{name: "AUTH"}, column{name: "PROJECT"}, column{name: "ENV"})
	v.static = func() []row {
		rows := make([]row, 0, len(a.opts.Contexts))
		for _, c := range a.opts.Contexts {
			name := c.Name
			if c.Name == a.ctx.Name {
				name += "(*)"
			}
			host, err := infisical.NormalizeHost(c.Host)
			if err != nil {
				host = c.Host
			}
			color := tcell.Color(0)
			if c.Danger {
				color = colErr
			}
			rows = append(rows, row{key: c.Name, color: color, cells: []string{name, host, c.Auth.Method, c.Project, c.Environment}})
		}
		return rows
	}
	v.afterLoad = func() { v.t.selectKey(a.ctx.Name) }
	v.acts = []action{keyAct(tcell.KeyEnter, "enter", "Use context", func() {
		if r, ok := v.t.selected(); ok {
			a.switchContext(r.key)
		}
	})}
	return v
}
