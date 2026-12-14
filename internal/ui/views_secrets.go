package ui

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/rivo/tview"
)

type revealed struct {
	value   string
	version int
}

// secretsView lists the folders and secrets at one env + path. Values are
// fetched one at a time, only when the user reveals or copies them.
type secretsView struct {
	*tableView
	project infisical.Project
	env     string
	path    string
	folders []infisical.Folder
	// selectAfterLoad puts the cursor on this key once loaded (find).
	selectAfterLoad string
	secrets         map[string]infisical.Secret
	revealed        map[string]revealed
}

const folderPrefix = "folder:"

func newSecretsView(a *App, p infisical.Project, env, path string) *secretsView {
	path = infisical.CleanPath(path)
	v := &secretsView{
		tableView: newTableView(a, env+":"+path, "Secrets"),
		project:   p, env: env, path: path,
		secrets:  map[string]infisical.Secret{},
		revealed: map[string]revealed{},
	}
	v.t.setScope(env + ":" + path)
	v.t.setColumns(column{name: "NAME"}, column{name: "VALUE", max: 60}, column{name: "VER", right: true},
		column{name: "TAGS"}, column{name: "COMMENT", expand: 1, max: 60}, column{name: "AGE", right: true})
	v.acts = []action{
		keyAct(tcell.KeyEnter, "enter", "Open/Describe", v.enter),
		runeAct('x', "Reveal", v.toggleReveal),
		runeAct('c', "Copy value", v.copyValue),
		runeAct('d', "Describe", v.describe),
		keyAct(tcell.KeyCtrlE, "ctrl-e", "Compare envs", v.compare),
		runeAct('i', "Imports", func() { a.push(newImportsView(a, v.project, v.env, v.path)) }),
		runeAct('E', "Export", v.export),
		runeAct('-', "Parent folder", v.parent),
		runeAct('D', "Diff envs", func() { a.push(newEnvDiffView(a, v.project, v.path)) }),
		runeAct('y', "Dynamic secrets", func() { a.push(newDynamicView(a, v.project, v.env, v.path)) }),
		runeAct('R', "Change requests", func() { pr := v.project; a.push(newChangesView(a, &pr)) }),
		runeAct('K', "K8s consumers", func() {
			if a.opts.Kube == nil {
				a.flash(colWarn, "kubernetes is not configured")
				return
			}
			a.push(newKubeView(a, &kubeFilter{project: v.project, env: v.env, path: v.path}))
		}),
	}
	for i, e := range p.Environments {
		if i >= 9 {
			break
		}
		slug := e.Slug
		act := runeAct(rune('1'+i), slug, func() { v.switchEnv(slug) })
		act.num = true
		if slug == env {
			act.hidden = true
		}
		v.acts = append(v.acts, act)
	}
	v.onShow = func() {
		proj := v.project
		a.setScope(&proj, v.env, v.path)
	}
	v.fetch = v.load
	v.afterLoad = func() {
		if v.selectAfterLoad != "" {
			v.t.selectKey(v.selectAfterLoad)
			v.selectAfterLoad = ""
		}
	}
	return v
}

func (v *secretsView) load(ctx context.Context, api infisical.API) (func(), error) {
	var (
		wg      sync.WaitGroup
		folders []infisical.Folder
		secrets []infisical.Secret
		fErr    error
		sErr    error
	)
	wg.Add(2)
	go func() { defer wg.Done(); folders, fErr = api.ListFolders(ctx, v.project.ID, v.env, v.path) }()
	go func() { defer wg.Done(); secrets, sErr = api.ListSecrets(ctx, v.project.ID, v.env, v.path) }()
	wg.Wait()
	if sErr != nil {
		return nil, sErr
	}
	if fErr != nil {
		// Folders are a nicety; still show the secrets.
		v.a.queue(func() { v.a.flash(colWarn, "folders: "+fErr.Error()) })
	}
	return func() {
		sort.Slice(folders, func(i, j int) bool { return folders[i].Name < folders[j].Name })
		sort.Slice(secrets, func(i, j int) bool { return secrets[i].Key < secrets[j].Key })
		v.folders = folders
		v.secrets = map[string]infisical.Secret{}
		for _, s := range secrets {
			v.secrets[s.Key] = s
			// Drop revealed values that changed underneath us.
			if r, ok := v.revealed[s.Key]; ok && r.version != s.Version {
				delete(v.revealed, s.Key)
			}
		}
		for k := range v.revealed {
			if _, ok := v.secrets[k]; !ok {
				delete(v.revealed, k)
			}
		}
		v.render()
	}, nil
}

func (v *secretsView) render() {
	rows := make([]row, 0, len(v.folders)+len(v.secrets))
	for _, f := range v.folders {
		rows = append(rows, row{key: folderPrefix + f.Name, color: colFolder, cells: []string{
			f.Name + "/", "", "", "", oneLine(f.Description, 0), age(f.UpdatedAt),
		}})
	}
	keys := make([]string, 0, len(v.secrets))
	for k := range v.secrets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s := v.secrets[k]
		val := mask
		if r, ok := v.revealed[k]; ok {
			val = oneLine(r.value, 0)
			if val == "" {
				val = "<empty>"
			}
		}
		tags := make([]string, 0, len(s.Tags))
		for _, t := range s.Tags {
			tags = append(tags, t.Slug)
		}
		var color tcell.Color
		if _, ok := v.revealed[k]; ok {
			color = colWarn
		}
		rows = append(rows, row{key: k, color: color, cells: []string{
			k, val, strconv.Itoa(s.Version), strings.Join(tags, ","), oneLine(s.Comment, 0), age(s.UpdatedAt),
		}})
	}
	v.t.setRows(rows)
}

// selectedSecret returns the secret under the cursor; ok is false on folders.
func (v *secretsView) selectedSecret() (infisical.Secret, bool) {
	r, ok := v.t.selected()
	if !ok || strings.HasPrefix(r.key, folderPrefix) {
		return infisical.Secret{}, false
	}
	s, ok := v.secrets[r.key]
	return s, ok
}

func (v *secretsView) enter() {
	r, ok := v.t.selected()
	if !ok {
		return
	}
	if name, isFolder := strings.CutPrefix(r.key, folderPrefix); isFolder {
		v.a.push(newSecretsView(v.a, v.project, v.env, infisical.JoinPath(v.path, name)))
		return
	}
	v.describe()
}

func (v *secretsView) parent() {
	if v.path == "/" {
		return
	}
	// If the previous view is the parent folder, just go back to it.
	if n := len(v.a.stack); n > 1 {
		if prev, ok := v.a.stack[n-2].(*secretsView); ok && prev.env == v.env && prev.path == infisical.ParentPath(v.path) {
			v.a.pop()
			return
		}
	}
	v.a.replaceTop(newSecretsView(v.a, v.project, v.env, infisical.ParentPath(v.path)))
}

func (v *secretsView) switchEnv(slug string) {
	if slug == v.env {
		return
	}
	nv := newSecretsView(v.a, v.project, slug, v.path)
	nv.t.setFilter(v.t.filter)
	v.a.replaceTop(nv)
}

func (v *secretsView) toggleReveal() {
	s, ok := v.selectedSecret()
	if !ok {
		return
	}
	if _, ok := v.revealed[s.Key]; ok {
		delete(v.revealed, s.Key)
		v.render()
		return
	}
	v.fetchValue(s.Key, func(sec infisical.Secret) {
		v.revealed[s.Key] = revealed{value: sec.Value, version: sec.Version}
		v.render()
	})
}

func (v *secretsView) fetchValue(key string, then func(infisical.Secret)) {
	var sec infisical.Secret
	v.a.load(func(ctx context.Context, api infisical.API) (func(), error) {
		var err error
		sec, err = api.GetSecret(ctx, v.project.ID, v.env, v.path, key)
		return nil, err
	}, func(err error) {
		if err == nil {
			then(sec)
		}
	})
}

func (v *secretsView) copyValue() {
	s, ok := v.selectedSecret()
	if !ok {
		return
	}
	if r, ok := v.revealed[s.Key]; ok {
		v.a.copyToClipboard(s.Key, r.value)
		return
	}
	v.fetchValue(s.Key, func(sec infisical.Secret) { v.a.copyToClipboard(s.Key, sec.Value) })
}

func (v *secretsView) describe() {
	if s, ok := v.selectedSecret(); ok {
		v.a.push(newDescribeView(v.a, v.project, v.env, v.path, s))
	}
}

func (v *secretsView) compare() {
	if s, ok := v.selectedSecret(); ok {
		v.a.push(newCompareView(v.a, v.project, v.path, s.Key))
	}
}

func (v *secretsView) export() {
	keys := make([]string, 0, len(v.secrets))
	for _, r := range v.t.visibleRows() {
		if !strings.HasPrefix(r.key, folderPrefix) {
			keys = append(keys, r.key)
		}
	}
	if len(keys) == 0 {
		v.a.flash(colWarn, "nothing to export")
		return
	}
	def := defaultExportName(v.project.Slug, v.env, v.path)
	v.a.prompt.ask(fmt.Sprintf("Export %d secrets to (.env, .json or .yaml): ", len(keys)), def, func(file string) {
		v.a.exportSecrets(v.project, v.env, v.path, keys, file)
	})
}

func (a *App) copyToClipboard(key, value string) {
	m, clears, err := a.clip.Copy(value)
	if err != nil {
		a.flash(colErr, "copy failed: "+err.Error())
		return
	}
	msg := fmt.Sprintf("Copied %s via %s", key, m)
	if clears {
		msg += fmt.Sprintf(" (cleared in %s)", a.opts.ClipboardClear)
	}
	a.flash(colOK, msg)
}

// ---- describe ----

type describeView struct {
	a       *App
	tv      *tview.TextView
	project infisical.Project
	env     string
	path    string
	secret  infisical.Secret
	value   *string
	acts    []action
}

func newDescribeView(a *App, p infisical.Project, env, path string, s infisical.Secret) *describeView {
	v := &describeView{a: a, tv: tview.NewTextView(), project: p, env: env, path: path, secret: s}
	v.tv.SetDynamicColors(true).SetWrap(true).SetScrollable(true)
	v.tv.SetBorder(true).SetBorderColor(colBorderFocus).SetBorderPadding(0, 0, 1, 1)
	v.tv.SetTitle(fmt.Sprintf(" %sDescribe%s(%s) ", tag(colTitle), tag(colTitleScope), tview.Escape(env+":"+infisical.JoinPath(path, s.Key))))
	v.acts = []action{
		runeAct('x', "Reveal", v.toggle),
		runeAct('c', "Copy value", v.copy),
		keyAct(tcell.KeyCtrlE, "ctrl-e", "Compare envs", func() { a.push(newCompareView(a, p, path, s.Key)) }),
	}
	v.render()
	return v
}

func (v *describeView) crumb() string              { return "describe" }
func (v *describeView) primitive() tview.Primitive { return v.tv }
func (v *describeView) actions() []action          { return v.acts }
func (v *describeView) activate()                  {}
func (v *describeView) setFilter(string)           {}
func (v *describeView) filterText() string         { return "" }

func (v *describeView) reload() {
	key := v.secret.Key
	var sec infisical.Secret
	v.a.load(func(ctx context.Context, api infisical.API) (func(), error) {
		var err error
		sec, err = api.GetSecret(ctx, v.project.ID, v.env, v.path, key)
		return nil, err
	}, func(err error) {
		if err != nil {
			return
		}
		if v.value != nil {
			val := sec.Value
			v.value = &val
		}
		sec.Value = ""
		v.secret = sec
		v.render()
	})
}

func (v *describeView) toggle() {
	if v.value != nil {
		v.value = nil
		v.render()
		return
	}
	var sec infisical.Secret
	v.a.load(func(ctx context.Context, api infisical.API) (func(), error) {
		var err error
		sec, err = api.GetSecret(ctx, v.project.ID, v.env, v.path, v.secret.Key)
		return nil, err
	}, func(err error) {
		if err == nil {
			val := sec.Value
			v.value = &val
			v.render()
		}
	})
}

func (v *describeView) copy() {
	if v.value != nil {
		v.a.copyToClipboard(v.secret.Key, *v.value)
		return
	}
	key := v.secret.Key
	var sec infisical.Secret
	v.a.load(func(ctx context.Context, api infisical.API) (func(), error) {
		var err error
		sec, err = api.GetSecret(ctx, v.project.ID, v.env, v.path, key)
		return nil, err
	}, func(err error) {
		if err == nil {
			v.a.copyToClipboard(key, sec.Value)
		}
	})
}

func (v *describeView) render() {
	s := v.secret
	esc := tview.Escape
	var b strings.Builder
	field := func(k, val string) {
		fmt.Fprintf(&b, "%s%-15s %s%s\n", tag(colInfoLabel), k+":", tag(colInfoValue), val)
	}
	field("Name", esc(s.Key))
	if v.value == nil {
		field("Value", mask+tag(colDim)+"  (x to reveal)")
	} else if strings.Contains(*v.value, "\n") {
		field("Value", tag(colDim)+"|")
		for _, l := range strings.Split(*v.value, "\n") {
			fmt.Fprintf(&b, "  %s%s\n", tag(colWarn), esc(l))
		}
	} else {
		field("Value", tag(colWarn)+esc(*v.value))
	}
	field("Project", esc(v.project.Name))
	field("Environment", esc(v.env))
	field("Path", esc(v.path))
	field("Type", esc(pick(s.Type, "shared")))
	field("Version", strconv.Itoa(s.Version))
	if s.Comment != "" {
		field("Comment", esc(s.Comment))
	}
	if len(s.Tags) > 0 {
		var tags []string
		for _, t := range s.Tags {
			tags = append(tags, t.Slug)
		}
		field("Tags", esc(strings.Join(tags, ", ")))
	}
	if len(s.Metadata) > 0 {
		field("Metadata", "")
		for _, m := range s.Metadata {
			val := m.Value
			if m.IsEncrypted {
				val = mask + " (encrypted)"
			}
			fmt.Fprintf(&b, "  %s%s: %s%s\n", tag(colMenuKey), esc(m.Key), tag(colInfoValue), esc(val))
		}
	}
	if s.ReminderRepeatDays > 0 || s.ReminderNote != "" {
		rem := ""
		if s.ReminderRepeatDays > 0 {
			rem = fmt.Sprintf("every %d days", s.ReminderRepeatDays)
		}
		if s.ReminderNote != "" {
			rem = strings.TrimSpace(rem + " — " + s.ReminderNote)
		}
		field("Reminder", esc(rem))
	}
	if s.IsRotated {
		field("Rotated", "yes (managed by a secret rotation)")
	}
	if s.SkipMultilineEncoding {
		field("Multiline", "not encoded")
	}
	if !s.CreatedAt.IsZero() {
		field("Created", fmt.Sprintf("%s (%s ago)", s.CreatedAt.Local().Format("2006-01-02 15:04:05"), age(s.CreatedAt)))
	}
	if !s.UpdatedAt.IsZero() {
		field("Updated", fmt.Sprintf("%s (%s ago)", s.UpdatedAt.Local().Format("2006-01-02 15:04:05"), age(s.UpdatedAt)))
	}
	if s.Actor != nil && (s.Actor.Name != "" || s.Actor.ActorID != "") {
		field("Last changed by", esc(strings.TrimSpace(s.Actor.ActorType+" "+pick(s.Actor.Name, s.Actor.ActorID))))
	}
	field("ID", esc(s.ID))
	v.tv.SetText(b.String())
}

// ---- compare across environments ----

type cmpResult struct {
	env     infisical.Environment
	secret  infisical.Secret
	missing bool
	err     error
}

func newCompareView(a *App, p infisical.Project, path, key string) *tableView {
	path = infisical.CleanPath(path)
	v := newTableView(a, "compare", "Compare")
	v.t.setScope(infisical.JoinPath(path, key))
	v.t.setColumns(column{name: "ENV"}, column{name: "STATUS"}, column{name: "VALUE", expand: 1, max: 70},
		column{name: "VER", right: true}, column{name: "AGE", right: true})
	var results []cmpResult
	show := false
	render := func() {
		// Group identical values: A is the first env's value, B the next
		// distinct one, and so on. Values are compared, never displayed,
		// unless revealed.
		groups := map[string]string{}
		next := 'A'
		rows := make([]row, 0, len(results))
		for _, r := range results {
			status, val := "", mask
			var color tcell.Color
			switch {
			case r.err != nil:
				status, val, color = "error", oneLine(r.err.Error(), 60), colErr
			case r.missing:
				status, val, color = "missing", "", colErr
			default:
				g, ok := groups[r.secret.Value]
				if !ok {
					g = string(next)
					groups[r.secret.Value] = g
					next++
				}
				status = "value " + g
				if g == "A" {
					color = colOK
				} else {
					color = colWarn
				}
				if show {
					val = oneLine(r.secret.Value, 0)
				}
			}
			ver, ag := "", ""
			if r.err == nil && !r.missing {
				ver, ag = strconv.Itoa(r.secret.Version), age(r.secret.UpdatedAt)
			}
			rows = append(rows, row{key: r.env.Slug, color: color, cells: []string{r.env.Slug, status, val, ver, ag}})
		}
		v.t.setRows(rows)
	}
	v.acts = []action{
		runeAct('x', "Reveal all", func() { show = !show; render() }),
		keyAct(tcell.KeyEnter, "enter", "Go to env", func() {
			if r, ok := v.t.selected(); ok {
				a.push(newSecretsView(a, p, r.key, path))
			}
		}),
	}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		proj, err := api.GetProject(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		res := make([]cmpResult, len(proj.Environments))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 4)
		for i, e := range proj.Environments {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				s, err := api.GetSecret(ctx, p.ID, e.Slug, path, key)
				res[i] = cmpResult{env: e, secret: s}
				switch {
				case infisical.IsNotFound(err):
					res[i].missing = true
				case err != nil:
					res[i].err = err
				}
			}()
		}
		wg.Wait()
		return func() {
			results = res
			render()
		}, nil
	}
	return v
}
