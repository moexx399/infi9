package ui

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/clipboard"
	"github.com/moexx399/infi9/internal/config"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/moexx399/infi9/internal/kube"
	"github.com/rivo/tview"
)

// Options configures the TUI.
type Options struct {
	Version  string
	Config   *config.Config // used to persist the current context; may be nil
	Contexts []config.Context
	Current  string // name of the context to open
	// Connect builds an authenticated API for a context. It runs off the UI
	// goroutine and should fail fast on bad credentials.
	Connect func(context.Context, config.Context) (infisical.API, error)
	// Startup target; each may be empty.
	Project, Env, Path string

	RefreshInterval time.Duration
	ClipboardClear  time.Duration
	// Screen overrides the terminal (tests use a simulation screen).
	Screen tcell.Screen
	// Exec runs an external command (the Infisical CLI) with the terminal.
	// Nil suspends the TUI and runs it for real; tests substitute a fake.
	Exec func(name string, args []string) error
	// ReadOnly disables approving or rejecting PAM requests everywhere.
	ReadOnly bool
	Hotkeys  []Hotkey
	Plugins  []Plugin
	// NoMouse leaves the mouse to the terminal (native text selection).
	NoMouse bool
	// StateDir keeps command history and recent places; "" keeps them in
	// memory only.
	StateDir string
	// CacheDir persists project and key-name metadata between runs ("" =
	// memory only). CacheTTL is how long cached metadata is used (0 = 5m).
	CacheDir string
	CacheTTL time.Duration
	// Kube reads the Infisical operator's resources; nil disables :k8s.
	Kube kube.Lister
	// KubeInPulse adds the cluster to :pulse.
	KubeInPulse bool
	// KubeClusters are the clusters :pulse checks (default: Kube).
	KubeClusters []kube.Lister
	// KubeFor builds the reader for another kubeconfig context (:kctx).
	KubeFor func(context string) kube.Lister
	// ExportDir is where exports (SVG charts) are written ("" = the
	// working directory).
	ExportDir string
}

func removed(v view) {
	if r, ok := v.(interface{ removed() }); ok {
		r.removed()
	}
}

// App is the infi9 TUI.
type App struct {
	tv   *tview.Application
	scr  tcell.Screen
	opts Options
	clip *clipboard.Clipboard

	// Connection state; only touched on the UI goroutine.
	ctx        config.Context
	api        infisical.API
	who        infisical.Identity
	connecting bool

	// Current scope, kept up to date as views activate.
	project *infisical.Project
	env     string
	path    string

	stack  []view
	pages  *tview.Pages
	header *header
	prompt *prompt
	crumbs *tview.TextView
	flashV *tview.TextView
	root   *tview.Flex
	body   *tview.Flex

	flashSeq   int
	hist       *history
	forceFresh bool
	cache      *infisical.Cached
	hotkeys    []boundHotkey
	plugins    []boundPlugin
	connSeq    int
	quit       context.CancelFunc
	baseCtx    context.Context

	mu      sync.Mutex
	stopped bool
}

// New builds the TUI and takes over the terminal. Call Run to start it.
func New(opts Options) (*App, error) {
	a := &App{tv: tview.NewApplication(), opts: opts, scr: opts.Screen}
	if a.scr == nil {
		s, err := tcell.NewScreen()
		if err != nil {
			return nil, err
		}
		a.scr = s
	}
	a.baseCtx, a.quit = context.WithCancel(context.Background())
	a.tv.SetScreen(a.scr)
	a.clip = clipboard.New(a.osc52, opts.ClipboardClear)
	a.bindExtensions()
	a.hist = loadHistory(opts.StateDir)

	a.header = newHeader(a)
	a.prompt = newPrompt(a)
	a.pages = tview.NewPages()
	a.crumbs = tview.NewTextView().SetDynamicColors(true)
	a.flashV = tview.NewTextView().SetDynamicColors(true)
	a.body = tview.NewFlex().SetDirection(tview.FlexRow).AddItem(a.pages, 0, 1, true)
	a.root = tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(a.header, 7, 0, false).
		AddItem(a.body, 0, 1, true).
		AddItem(a.crumbs, 1, 0, false).
		AddItem(a.flashV, 1, 0, false)
	a.tv.SetRoot(a.root, true).SetInputCapture(a.onKey)
	if !opts.NoMouse {
		a.tv.EnableMouse(true).SetMouseCapture(a.onMouse)
	}
	return a, nil
}

// Run starts the event loop and blocks until the user quits.
func (a *App) Run() error {
	ctx, ok := a.findContext(a.opts.Current)
	if !ok && len(a.opts.Contexts) > 0 {
		ctx = a.opts.Contexts[0]
	}
	if ctx.Name != "" {
		a.connect(ctx, true)
	} else {
		a.resetStack(newContextsView(a))
		a.flash(colWarn, "No context configured: add one with `infi9 ctx add`")
	}
	if a.opts.RefreshInterval > 0 {
		go a.autoRefresh(a.opts.RefreshInterval)
	}
	err := a.tv.Run()
	a.quit()
	a.clip.Close()
	return err
}

// Stop ends the event loop.
func (a *App) Stop() {
	a.mu.Lock()
	a.stopped = true
	a.mu.Unlock()
	a.tv.Stop()
}

func (a *App) osc52(b []byte) {
	if s := a.screen(); s != nil {
		s.SetClipboard(b)
	}
}

func (a *App) screen() tcell.Screen { return a.scr }

func (a *App) findContext(name string) (config.Context, bool) {
	for _, c := range a.opts.Contexts {
		if c.Name == name {
			return c, true
		}
	}
	return config.Context{}, false
}

// connect switches to a context. startup applies the --project/--env/--path
// target (or the context's defaults).
func (a *App) connect(c config.Context, startup bool) {
	a.connSeq++
	seq := a.connSeq
	a.connecting = true
	a.ctx = c
	a.api = nil
	a.who = infisical.Identity{}
	a.project, a.env, a.path = nil, "", ""
	a.flash(colFlashInfo, fmt.Sprintf("Connecting to %s…", c.Name))
	a.header.update()
	go func() {
		ctx, cancel := context.WithTimeout(a.baseCtx, 60*time.Second)
		defer cancel()
		api, err := a.opts.Connect(ctx, c)
		var who infisical.Identity
		var cached *infisical.Cached
		if err == nil {
			who, _ = api.Whoami(ctx)
			ttl := a.opts.CacheTTL
			if ttl <= 0 {
				ttl = 5 * time.Minute
			}
			cached = &infisical.Cached{API: api, Dir: a.opts.CacheDir, TTL: ttl,
				Key: infisical.CacheKey(api.Host(), c.Name+"|"+who.ID)}
			api = cached
		}
		a.queue(func() {
			if seq != a.connSeq {
				return
			}
			a.connecting = false
			if err != nil {
				a.header.update()
				a.resetStack(newContextsView(a))
				a.flash(colErr, fmt.Sprintf("%s: %v", c.Name, err))
				return
			}
			a.api, a.who, a.cache = api, who, cached
			a.header.update()
			a.flash(colOK, fmt.Sprintf("Connected to %s", c.Name))
			project, env, path := c.Project, c.Environment, c.Path
			if startup {
				project, env, path = pick(a.opts.Project, project), pick(a.opts.Env, env), pick(a.opts.Path, path)
			}
			pv := newProjectsView(a, project)
			pv.open, pv.openEnv, pv.openPath = project, env, path
			a.resetStack(pv)
		})
	}()
}

func pick(override, def string) string {
	if override != "" {
		return override
	}
	return def
}

// switchContext connects to a named context and remembers it as current.
func (a *App) switchContext(name string) {
	c, ok := a.findContext(name)
	if !ok {
		a.flash(colErr, fmt.Sprintf("unknown context %q", name))
		return
	}
	if cfg := a.opts.Config; cfg != nil {
		if _, ok := cfg.Get(name); ok && cfg.CurrentContext != name {
			cfg.CurrentContext = name
			if err := cfg.Save(); err != nil {
				a.flash(colWarn, "could not save current context: "+err.Error())
			}
		}
	}
	a.connect(c, false)
}

// queue runs f on the UI goroutine and redraws.
func (a *App) queue(f func()) {
	a.mu.Lock()
	stopped := a.stopped
	a.mu.Unlock()
	if stopped {
		return
	}
	a.tv.QueueUpdateDraw(f)
}

// load runs fetch off the UI goroutine, then apply on it. Errors are flashed.
func (a *App) load(fetch func(ctx context.Context, api infisical.API) (apply func(), err error), done func(error)) {
	api := a.api
	if api == nil {
		if done != nil {
			done(errors.New("not connected"))
		}
		return
	}
	fresh := a.forceFresh
	a.forceFresh = false
	go func() {
		ctx, cancel := context.WithTimeout(a.baseCtx, 45*time.Second)
		defer cancel()
		if fresh {
			ctx = context.WithValue(ctx, freshKey{}, true)
		}
		apply, err := fetch(ctx, api)
		a.queue(func() {
			if api != a.api { // context switched meanwhile
				return
			}
			if err == nil && apply != nil {
				apply()
			}
			if err != nil {
				a.flashErr(err)
			}
			if done != nil {
				done(err)
			}
			a.header.update()
		})
	}()
}

func (a *App) flashErr(err error) {
	msg := err.Error()
	switch {
	case infisical.IsForbidden(err):
		msg += " (the identity lacks permission for this)"
	case infisical.IsTokenRejected(err):
		msg += " (token invalid or expired: re-run `infi9 login`)"
	case errors.Is(err, context.DeadlineExceeded):
		msg = "request timed out: " + msg
	}
	a.flash(colErr, msg)
}

// flash shows a message on the bottom line for a few seconds.
func (a *App) flash(c tcell.Color, msg string) {
	a.flashSeq++
	seq := a.flashSeq
	icon := "ℹ"
	switch c {
	case colErr:
		icon = "✗"
	case colWarn:
		icon = "!"
	case colOK:
		icon = "✓"
	}
	a.flashV.SetText(fmt.Sprintf("%s%s %s", tag(c), icon, tview.Escape(oneLine(msg, 0))))
	d := 5 * time.Second
	if c == colErr {
		d = 12 * time.Second
	}
	time.AfterFunc(d, func() {
		a.queue(func() {
			if seq == a.flashSeq {
				a.flashV.SetText("")
			}
		})
	})
}

func (a *App) top() view {
	if len(a.stack) == 0 {
		return nil
	}
	return a.stack[len(a.stack)-1]
}

func (a *App) pageName(i int) string { return fmt.Sprintf("v%d", i) }

func (a *App) push(v view) {
	a.stack = append(a.stack, v)
	a.pages.AddAndSwitchToPage(a.pageName(len(a.stack)-1), v.primitive(), true)
	a.show()
}

func (a *App) pop() {
	if len(a.stack) <= 1 {
		return
	}
	a.pages.RemovePage(a.pageName(len(a.stack) - 1))
	gone := a.stack[len(a.stack)-1]
	a.stack = a.stack[:len(a.stack)-1]
	a.pages.SwitchToPage(a.pageName(len(a.stack) - 1))
	removed(gone)
	a.show()
}

// replaceTop swaps the top view (e.g. switching env in place).
func (a *App) replaceTop(v view) {
	if len(a.stack) == 0 {
		a.push(v)
		return
	}
	a.pages.RemovePage(a.pageName(len(a.stack) - 1))
	removed(a.stack[len(a.stack)-1])
	a.stack = a.stack[:len(a.stack)-1]
	a.push(v)
}

// resetStack replaces the stack; only the top view is activated.
func (a *App) resetStack(vs ...view) {
	for i, old := range a.stack {
		a.pages.RemovePage(a.pageName(i))
		removed(old)
	}
	a.stack = nil
	for i, v := range vs {
		a.stack = append(a.stack, v)
		a.pages.AddPage(a.pageName(i), v.primitive(), true, i == len(vs)-1)
	}
	a.show()
}

func (a *App) show() {
	v := a.top()
	if v == nil {
		return
	}
	a.tv.SetFocus(v.primitive())
	v.activate()
	a.updateCrumbs()
	a.header.update()
}

func (a *App) updateCrumbs() {
	var b strings.Builder
	for i, v := range a.stack {
		bg := colCrumbBg
		if i == len(a.stack)-1 {
			bg = colCrumbActive
		}
		fmt.Fprintf(&b, "[%s:%s:b] <%s> [-:-:-] ", colCursorFg.CSS(), bg.CSS(), tview.Escape(v.crumb()))
	}
	a.crumbs.SetText(b.String())
}

// setScope records where the user is, for commands and the header.
func (a *App) setScope(p *infisical.Project, env, path string) {
	a.project, a.env, a.path = p, env, path
	a.recordPlace(p, env, path)
	a.header.update()
}

func (a *App) globalActions() []action {
	return []action{
		{key: tcell.KeyRune, r: ':', label: ":", desc: "Command"},
		{key: tcell.KeyRune, r: '/', label: "/", desc: "Filter"},
		{key: tcell.KeyRune, r: '?', label: "?", desc: "Help"},
		{key: tcell.KeyCtrlR, label: "ctrl-r", desc: "Reload"},
		{key: tcell.KeyEscape, label: "esc", desc: "Back/Clear"},
		{key: tcell.KeyCtrlC, label: "ctrl-c", desc: "Quit"},
	}
}

func (a *App) onKey(ev *tcell.EventKey) *tcell.EventKey {
	if a.prompt.active() {
		return ev
	}
	if ev.Key() == tcell.KeyCtrlC {
		a.Stop()
		return nil
	}
	v := a.top()
	// Forms (start session) get every key; esc cancels them.
	if c, ok := v.(interface{ capturesInput() bool }); ok && c.capturesInput() {
		if ev.Key() == tcell.KeyEscape {
			a.pop()
			return nil
		}
		return ev
	}
	switch {
	case ev.Key() == tcell.KeyRune && ev.Rune() == ':':
		a.prompt.open(promptCommand)
		return nil
	case ev.Key() == tcell.KeyRune && ev.Rune() == '/':
		if v != nil {
			a.prompt.open(promptFilter)
		}
		return nil
	case ev.Key() == tcell.KeyRune && ev.Rune() == '?':
		if _, isHelp := v.(*helpView); !isHelp {
			a.push(newHelpView(a))
		}
		return nil
	case ev.Key() == tcell.KeyCtrlR:
		if v != nil {
			a.forceFresh = true
			v.reload()
			a.forceFresh = false
		}
		return nil
	case ev.Key() == tcell.KeyEscape:
		if v != nil && v.filterText() != "" {
			v.setFilter("")
			return nil
		}
		a.pop()
		return nil
	}
	if v == nil {
		return ev
	}
	for _, act := range v.actions() {
		if act.fn != nil && act.matches(ev) {
			act.fn()
			return nil
		}
	}
	for _, act := range a.pluginActions(v) {
		if act.fn != nil && a.pluginMatches(act, ev) {
			act.fn()
			return nil
		}
	}
	for _, h := range a.hotkeys {
		if h.spec.matches(ev) {
			a.runCommand(h.Command)
			return nil
		}
	}
	return ev
}

func (a *App) autoRefresh(every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-a.baseCtx.Done():
			return
		case <-t.C:
			a.queue(func() {
				if v := a.top(); v != nil && !a.prompt.active() && a.api != nil {
					if r, ok := v.(interface{ autoReload() }); ok {
						a.forceFresh = true
						r.autoReload()
						a.forceFresh = false
					}
				}
			})
		}
	}
}

// commands lists the command-bar verbs and their aliases.
var commands = []struct {
	names []string
	desc  string
}{
	{[]string{"ctx", "context", "contexts"}, "Contexts; `:ctx NAME` switches"},
	{[]string{"proj", "project", "projects", "p"}, "Projects; `:proj NAME` opens one"},
	{[]string{"env", "envs", "environments", "e"}, "Environments; `:env SLUG` opens one"},
	{[]string{"sec", "secret", "secrets", "s"}, "Secrets; `:sec [ENV:]/PATH` jumps"},
	{[]string{"imp", "imports"}, "Secret imports at the current path"},
	{[]string{"tag", "tags"}, "Project tags"},
	{[]string{"cert", "certs", "certificates"}, "Certificates (Certificate Manager)"},
	{[]string{"app", "apps", "applications"}, "Certificate applications"},
	{[]string{"ca", "cas"}, "Certificate authorities"},
	{[]string{"profile", "profiles", "prof"}, "Certificate profiles"},
	{[]string{"alert", "alerts"}, "Certificate alerts"},
	{[]string{"pam", "acct", "accounts"}, "PAM accounts"},
	{[]string{"pf", "pamfolders"}, "PAM folders"},
	{[]string{"session", "sessions", "ss"}, "PAM sessions"},
	{[]string{"approvals", "approve"}, "PAM access requests waiting for you"},
	{[]string{"find", "grep", "f"}, "Find a key in every project and env: `:find REGEX`"},
	{[]string{"diff"}, "Compare the current folder across all environments"},
	{[]string{"expiry", "expiring", "x"}, "Certificates, CAs, client secrets and grants expiring"},
	{[]string{"syncs", "sync"}, "Secret and certificate sync health"},
	{[]string{"rot", "rotations"}, "Secret rotations"},
	{[]string{"dyn", "dynamic"}, "Dynamic secrets at the current path"},
	{[]string{"audit", "logs"}, "Audit log (project or organization)"},
	{[]string{"access", "members"}, "Users, groups and identities in the project"},
	{[]string{"roles"}, "Project roles"},
	{[]string{"identities", "ids"}, "Organization machine identities"},
	{[]string{"keys", "kms"}, "KMS keys"},
	{[]string{"findings", "scan"}, "Secret scanning findings"},
	{[]string{"pulse", "overview"}, "Health overview"},
	{[]string{"gateways", "gw", "relays"}, "Gateways and relays with health"},
	{[]string{"connections", "conns", "conn"}, "App connections and what depends on them"},
	{[]string{"history", "hist"}, "Recently visited places and commands"},
	{[]string{"cr", "changes", "changerequests"}, "Secret change requests (approval workflows)"},
	{[]string{"k8s", "kube", "operator"}, "Kubernetes resources using Infisical (operator, External Secrets, cert-manager)"},
	{[]string{"xray", "tree"}, "A namespace's Infisical flows as a flowchart, down to the pods, with problems found (:xray NAMESPACE)"},
	{[]string{"kctx", "cluster", "clusters"}, "Switch the Kubernetes cluster (kubeconfig context) for :k8s and :xray (:kctx NAME)"},
	{[]string{"help", "h"}, "Key bindings"},
	{[]string{"q", "quit", "q!", "exit"}, "Quit"},
}

func commandNames() []string {
	var out []string
	for _, c := range commands {
		out = append(out, c.names...)
	}
	sort.Strings(out)
	return out
}

// runCommand executes a command-bar line such as "sec prod:/backend".
func (a *App) runCommand(line string) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return
	}
	verb, arg := strings.ToLower(fields[0]), strings.Join(fields[1:], " ")
	a.recordCommand(line)
	is := func(names ...string) bool {
		for _, n := range names {
			if verb == n {
				return true
			}
		}
		return false
	}
	switch {
	case is("q", "quit", "q!", "exit"):
		a.Stop()
	case is("help", "h", "?"):
		a.push(newHelpView(a))
	case is("ctx", "context", "contexts"):
		if arg != "" {
			a.switchContext(arg)
			return
		}
		a.push(newContextsView(a))
	case is("history", "hist"):
		a.push(newHistoryView(a))
	case a.api == nil:
		a.flash(colWarn, "not connected; pick a context with :ctx")
	case is("cr", "changes", "changerequests"):
		if a.project != nil && isSecretProject(*a.project) && arg != "all" {
			pr := *a.project
			a.push(newChangesView(a, &pr))
		} else {
			a.push(newChangesView(a, nil))
		}
	case is("k8s", "kube", "operator"):
		if a.opts.Kube == nil {
			a.flash(colWarn, "kubernetes is not configured")
			return
		}
		a.push(newKubeView(a, nil))
	case is("kctx", "kcontext", "cluster", "clusters"):
		switch {
		case a.opts.Kube == nil:
			a.flash(colWarn, "kubernetes is not configured")
		case arg != "":
			a.switchKubeContext(arg)
		default:
			a.push(newKubeContextsView(a))
		}
	case is("xray", "tree"):
		switch {
		case a.opts.Kube == nil:
			a.flash(colWarn, "kubernetes is not configured")
		case arg != "":
			a.push(newXrayView(a, arg))
		default:
			a.push(newXrayNamespacesView(a))
		}
	case is("gateways", "gw", "relays"):
		a.push(newGatewaysView(a))
	case is("connections", "conns", "conn"):
		a.push(newConnectionsView(a))
	case is("proj", "project", "projects", "p"):
		pv := newProjectsView(a, arg)
		pv.open = arg
		a.resetStack(pv)
	case is("cert", "certs", "certificates"):
		a.withProjectOfType(infisical.ProjectCertManager, func(p infisical.Project) { a.resetStack(a.typedChain(p, nil)...) })
	case is("app", "apps", "applications"):
		a.withProjectOfType(infisical.ProjectCertManager, func(p infisical.Project) { a.resetStack(a.typedChain(p, newAppsView(a, p))...) })
	case is("ca", "cas"):
		a.withProjectOfType(infisical.ProjectCertManager, func(p infisical.Project) { a.resetStack(a.typedChain(p, newCAsView(a, p))...) })
	case is("profile", "profiles", "prof"):
		a.withProjectOfType(infisical.ProjectCertManager, func(p infisical.Project) { a.resetStack(a.typedChain(p, newProfilesView(a, p, "", ""))...) })
	case is("alert", "alerts"):
		a.withProjectOfType(infisical.ProjectCertManager, func(p infisical.Project) { a.resetStack(a.typedChain(p, newAlertsView(a, p))...) })
	case is("pam", "acct", "accounts"):
		a.withProjectOfType(infisical.ProjectPAM, func(p infisical.Project) { a.resetStack(a.typedChain(p, nil)...) })
	case is("pf", "pamfolders"):
		a.withProjectOfType(infisical.ProjectPAM, func(p infisical.Project) { a.resetStack(a.typedChain(p, newPamFoldersView(a, p))...) })
	case is("approvals", "approve"):
		a.withProjectOfType(infisical.ProjectPAM, func(p infisical.Project) { a.resetStack(a.typedChain(p, newApprovalsView(a, p))...) })
	case is("find", "grep", "f"):
		if arg == "" {
			a.flash(colWarn, "usage: :find REGEX   (matches key names and paths)")
			return
		}
		a.push(newFindView(a, arg))
	case is("diff"):
		if a.needProject() {
			a.push(newEnvDiffView(a, *a.project, pick(arg, pick(a.path, "/"))))
		}
	case is("expiry", "expiring", "x"):
		a.push(newExpiryView(a))
	case is("syncs", "sync"):
		a.push(newSyncsView(a))
	case is("rot", "rotations"):
		a.push(newRotationsView(a))
	case is("dyn", "dynamic"):
		if !a.needProject() {
			return
		}
		if a.env == "" {
			a.flash(colWarn, "no environment selected: open one first (:env)")
			return
		}
		a.push(newDynamicView(a, *a.project, a.env, pick(a.path, "/")))
	case is("audit", "logs"):
		a.push(newAuditView(a, a.project))
	case is("access", "members"):
		if a.project == nil {
			a.flash(colWarn, "no project selected: pick one with :proj")
			return
		}
		a.push(newMembersView(a, *a.project))
	case is("roles"):
		if a.project == nil {
			a.flash(colWarn, "no project selected: pick one with :proj")
			return
		}
		a.push(newRolesView(a, *a.project))
	case is("identities", "ids"):
		a.push(newIdentitiesView(a))
	case is("keys", "kms"):
		a.withProjectOfType(infisical.ProjectKMS, func(p infisical.Project) { a.resetStack(a.typedChain(p, nil)...) })
	case is("findings", "scan"):
		a.withProjectOfType(infisical.ProjectSecretScanning, func(p infisical.Project) { a.resetStack(a.typedChain(p, nil)...) })
	case is("pulse", "overview"):
		a.push(newPulseView(a))
	case is("session", "sessions", "ss"):
		a.withProjectOfType(infisical.ProjectPAM, func(p infisical.Project) { a.resetStack(a.typedChain(p, newPamSessionsView(a, p, ""))...) })
	case is("tag", "tags"):
		if a.needProject() {
			a.resetStack(a.chain(a.env != "", newTagsView(a, *a.project))...)
		}
	case is("env", "envs", "environments", "e"):
		if !a.needProject() {
			return
		}
		ev := newEnvsView(a, *a.project, arg)
		ev.open = arg
		a.resetStack(newProjectsView(a, a.project.ID), ev)
	case is("sec", "secret", "secrets", "s"):
		if !a.needProject() {
			return
		}
		env, path := a.env, a.path
		if arg != "" {
			if i := strings.Index(arg, ":"); i >= 0 {
				env, path = arg[:i], arg[i+1:]
			} else if strings.HasPrefix(arg, "/") {
				path = arg
			} else {
				env, path = arg, "/"
			}
		}
		if env == "" {
			a.flash(colWarn, "no environment selected: use :sec ENV:/PATH or pick one with :env")
			return
		}
		a.env = env
		a.resetStack(a.chain(true, newSecretsView(a, *a.project, env, path))...)
	case is("imp", "imports"):
		if !a.needProject() {
			return
		}
		if a.env == "" {
			a.flash(colWarn, "no environment selected: pick one with :env")
			return
		}
		a.resetStack(a.chain(true, newImportsView(a, *a.project, a.env, a.path))...)
	default:
		a.flash(colWarn, fmt.Sprintf("unknown command %q; try :help", verb))
	}
}

// chain builds projects > envs [> leaf] so esc walks back up the hierarchy.
func (a *App) chain(withEnv bool, leaf view) []view {
	vs := []view{newProjectsView(a, a.project.ID)}
	if withEnv {
		vs = append(vs, newEnvsView(a, *a.project, a.env))
	}
	return append(vs, leaf)
}

// needProject checks that a secret project is selected (for :env, :sec,
// :imp and :tag).
func (a *App) needProject() bool {
	if a.project == nil {
		a.flash(colWarn, "no project selected: pick one with :proj")
		return false
	}
	if !isSecretProject(*a.project) {
		a.flash(colWarn, fmt.Sprintf("%s is a %s project; pick a secrets project with :proj", a.project.Name, typeLabel(a.project.Type)))
		return false
	}
	return true
}

// typedChain builds projects > project home [> leaf] for certificate and
// PAM projects, so esc walks back up.
func (a *App) typedChain(p infisical.Project, leaf view) []view {
	a.project = &p
	vs := []view{newProjectsView(a, p.ID), projectHome(a, p)}
	if leaf != nil {
		vs = append(vs, leaf)
	}
	return vs
}

// withProjectOfType runs f with the current project if it has type typ,
// otherwise with the first visible project of that type.
func (a *App) withProjectOfType(typ string, f func(infisical.Project)) {
	if a.project != nil && a.project.Type == typ {
		f(*a.project)
		return
	}
	var found *infisical.Project
	a.load(func(ctx context.Context, api infisical.API) (func(), error) {
		ps, err := api.ListProjects(ctx)
		if err != nil {
			return nil, err
		}
		sort.Slice(ps, func(i, j int) bool { return strings.ToLower(ps[i].Name) < strings.ToLower(ps[j].Name) })
		for _, p := range ps {
			if p.Type == typ {
				found = &p
				break
			}
		}
		return nil, nil
	}, func(err error) {
		switch {
		case err != nil:
		case found == nil:
			a.flash(colWarn, fmt.Sprintf("no %s project is visible to this identity", typeLabel(typ)))
		default:
			f(*found)
		}
	})
}
