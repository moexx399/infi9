package ui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/moexx399/infi9/internal/kube"
	"github.com/rivo/tview"
)

// xrayView draws one namespace's Infisical flows: by default as a
// left-to-right flowchart (connection → auth → InfisicalStaticSecret →
// Secret → ExternalSecret template → Secret → Deployment, plus External
// Secrets stores and cert-manager issuers), or as a tree (v toggles).
type xrayView struct {
	a      *App
	ns     string
	pages  *tview.Pages
	flow   *flowCanvas
	probs  *tview.TextView
	fpage  *tview.Flex
	issues []kube.ProblemRef
	issueN int
	tree   bool // tree mode
	graph  *kube.Graph
	tv     *tview.TreeView
	acts   []action
	nodes  map[*tview.TreeNode]*kube.Node
	texts  map[*tview.TreeNode][2]string // colored, plain
	sel    *tview.TreeNode               // shown plain
	gen    int
	loaded bool
	count  int
	ctx    string
}

func newXrayView(a *App, ns string) *xrayView {
	v := &xrayView{a: a, ns: ns, tv: tview.NewTreeView(), nodes: map[*tview.TreeNode]*kube.Node{}, texts: map[*tview.TreeNode][2]string{},
		pages: tview.NewPages(), flow: newFlowCanvas()}
	v.probs = tview.NewTextView().SetDynamicColors(true).SetWrap(false)
	v.probs.SetBorder(true).SetBorderColor(colBorder).SetTitleAlign(tview.AlignLeft).SetBorderPadding(0, 0, 1, 1)
	v.probs.SetBackgroundColor(colBg)
	v.fpage = tview.NewFlex().SetDirection(tview.FlexRow).AddItem(v.flow, 0, 1, true)
	v.pages.AddPage("flow", v.fpage, true, true)
	v.pages.AddPage("tree", v.tv, true, false)
	// Color tags would override the cursor's foreground, so the selected
	// line is shown as plain text (black on aqua, like table rows).
	v.tv.SetChangedFunc(v.highlight)
	v.tv.SetGraphicsColor(colBorder)
	v.tv.SetBorder(true).SetBorderColor(colBorderFocus).SetBorderPadding(0, 0, 1, 1)
	v.tv.SetBackgroundColor(colBg)
	v.ctx = a.kubeContext()
	v.setTitle("loading…")
	selected := func() (*kube.Node, bool) {
		n := v.nodes[v.tv.GetCurrentNode()]
		if !v.tree {
			n = v.flow.selected()
		}
		return n, n != nil
	}
	describe := func() {
		n, ok := selected()
		switch {
		case !ok:
		case n.Res != nil:
			kubeDescribe(a, *n.Res, n)
		case v.graph != nil:
			nodeDescribe(a, v.graph, n)
		}
	}
	v.acts = []action{
		keyAct(tcell.KeyEnter, "enter", "Describe", describe),
		runeAct('d', "Describe", describe),
		runeAct('o', "Open in Infisical", func() {
			if n, ok := selected(); ok && n.Res != nil {
				kubeOpen(a, *n.Res)
			} else {
				a.flash(colFlashInfo, "select an Infisical resource")
			}
		}),
		runeAct('v', "Flowchart/tree", func() {
			// Keep the selection when switching.
			if n, ok := selected(); ok {
				if v.tree {
					for i, b := range v.flow.layout.Boxes {
						if b.Node == n {
							v.flow.sel, v.flow.follow = i, true
						}
					}
				} else {
					for tn, node := range v.nodes {
						if node.Key == n.Key {
							v.tv.SetCurrentNode(tn)
							v.highlight(tn)
						}
					}
				}
			}
			v.tree = !v.tree
			v.pages.SwitchToPage(map[bool]string{true: "tree", false: "flow"}[v.tree])
			a.tv.SetFocus(v.primitiveFocus())
			v.setTitle("")
		}),
		runeAct('m', "Copy as Mermaid", func() {
			if v.graph == nil {
				return
			}
			src := v.graph.Mermaid(v.ns)
			m, err := a.clip.CopyPlain(src)
			if err != nil {
				a.flash(colErr, "copy failed: "+err.Error())
				return
			}
			a.flash(colOK, fmt.Sprintf("Copied the %s flowchart as Mermaid (%d lines) via %s", v.ns, strings.Count(src, "\n"), m))
		}),
		runeAct(' ', "Fold/unfold (tree)", func() {
			if n := v.tv.GetCurrentNode(); v.tree && n != nil && len(n.GetChildren()) > 0 {
				n.SetExpanded(!n.IsExpanded())
			}
		}),
		runeAct('p', "Next problem", func() {
			if len(v.issues) == 0 {
				a.flash(colOK, "no problems found in "+v.ns)
				return
			}
			pr := v.issues[v.issueN%len(v.issues)]
			v.issueN++
			v.selectNode(pr.Node.Key)
			a.flash(problemColor(pr.Problem.Sev), fmt.Sprintf("%d/%d %s %s: %s", (v.issueN-1)%len(v.issues)+1, len(v.issues), pr.Node.Kind, pr.Node.Ref(), pr.Problem.Text))
		}),
		runeAct('e', "Export SVG", func() {
			if v.graph == nil {
				return
			}
			name := fmt.Sprintf("infi9-%s-%s.svg", safeName(pick(v.ctx, "cluster")), safeName(v.ns))
			path := filepath.Join(pick(a.opts.ExportDir, "."), name)
			svg := v.graph.Flow(v.ns).SVG(pick(v.ctx, "current context") + " / " + v.ns)
			if err := os.WriteFile(path, []byte(svg), 0o644); err != nil {
				a.flash(colErr, "export failed: "+err.Error())
				return
			}
			if abs, err := filepath.Abs(path); err == nil {
				path = abs
			}
			a.flash(colOK, "Wrote "+path)
		}),
		runeAct('n', "Namespaces", func() { a.push(newXrayNamespacesView(a)) }),
	}
	v.acts[5].label = "space"
	return v
}

// selectNode selects a node in the chart and the tree.
func (v *xrayView) selectNode(key string) {
	if v.flow.layout != nil {
		for i, b := range v.flow.layout.Boxes {
			if b.Node != nil && b.Node.Key == key {
				v.flow.sel, v.flow.follow = i, true
			}
		}
	}
	for tn, node := range v.nodes {
		if node.Key == key {
			v.tv.SetCurrentNode(tn)
			v.highlight(tn)
			break
		}
	}
}

func safeName(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '/' || r == ':' || r == ' ' || r == '\\' {
			return '_'
		}
		return r
	}, s)
}

// showProblems fills the panel under the chart.
func (v *xrayView) showProblems(notes kube.Notes) {
	v.fpage.Clear().AddItem(v.flow, 0, 1, true)
	var lines []string
	for i, pr := range v.issues {
		if i == 6 {
			lines = append(lines, fmt.Sprintf("%s… %d more (p walks them all)", tag(colDim), len(v.issues)-6))
			break
		}
		lines = append(lines, fmt.Sprintf("%s%-8s %s%s %s%s", tag(problemColor(pr.Problem.Sev)), problemLabel(pr.Problem.Sev), tag(colInfoLabel), pr.Node.Kind,
			tag(colInfoValue), tview.Escape(pr.Node.Ref()+": "+pr.Problem.Text)))
	}
	var off []string
	if notes.Workloads != nil && notes.Pods == nil {
		off = append(off, "reload check off (workloads not readable)")
	}
	if notes.SecretMeta != nil {
		if errors.Is(notes.SecretMeta, kube.ErrSecretMetadataOff) {
			off = append(off, "stale-pod check off (kubernetes.secretMetadata)")
		} else {
			off = append(off, "stale-pod check off (Secret metadata not readable)")
		}
	}
	if len(off) > 0 {
		lines = append(lines, tag(colDim)+strings.Join(off, "; "))
	}
	if len(lines) == 0 {
		return
	}
	title := fmt.Sprintf(" %sProblems%s[%d[] ", tag(colTitle), tag(colCounter), len(v.issues))
	if len(v.issues) == 0 {
		title = fmt.Sprintf(" %sNo problems found ", tag(colOK))
	}
	v.probs.SetTitle(title)
	v.probs.SetText(strings.Join(lines, "\n"))
	v.fpage.AddItem(v.probs, len(lines)+2, 0, false)
}

func (v *xrayView) primitiveFocus() tview.Primitive {
	if v.tree {
		return v.tv
	}
	return v.flow
}

func (v *xrayView) crumb() string              { return "xray" }
func (v *xrayView) primitive() tview.Primitive { return v.pages }
func (v *xrayView) actions() []action          { return v.acts }
func (v *xrayView) setFilter(string)           {}
func (v *xrayView) filterText() string         { return "" }

func (v *xrayView) activate() {
	if !v.loaded {
		v.reload()
	}
}

func (v *xrayView) setTitle(state string) {
	mode := "flow"
	if v.tree {
		mode = "tree"
	}
	t := fmt.Sprintf(" %sXray%s(%s · %s · %s)", tag(colTitle), tag(colTitleScope), tview.Escape(pick(v.ctx, "current context")), tview.Escape(v.ns), mode)
	if v.loaded {
		t += fmt.Sprintf("%s[%d[]", tag(colCounter), v.count)
	}
	if state != "" {
		t += " " + tag(colDim) + state
	}
	v.tv.SetTitle(t + " ")
	v.flow.SetTitle(t + " ")
}

func (v *xrayView) reload() {
	l := v.a.opts.Kube
	if l == nil {
		v.a.flash(colWarn, "kubernetes is not configured")
		return
	}
	v.gen++
	g := v.gen
	ns := v.ns
	v.a.load(func(ctx context.Context, _ infisical.API) (func(), error) {
		res, graph, notes, err := kube.Inspect(ctx, l, ns, time.Now())
		if err != nil {
			return nil, err
		}
		podErr := notes.Pods
		issues := graph.Problems(ns)
		tree := graph.Tree(ns)
		flow := graph.Flow(ns)
		return func() {
			if g != v.gen {
				return
			}
			v.ctx = res.Context
			v.graph = graph
			v.flow.set(flow)
			v.issues, v.issueN = issues, 0
			v.showProblems(notes)
			v.render(tree)
			switch {
			case podErr != nil:
				v.a.flash(colWarn, "pods not readable, workloads not shown: "+oneLine(podErr.Error(), 90))
			case len(tree) == 0:
				v.a.flash(colFlashInfo, "nothing in namespace "+ns+" uses Infisical")
			case len(issues) > 0:
				v.a.flash(problemColor(issues[0].Problem.Sev), fmt.Sprintf("%d problem(s) in %s; p walks them", len(issues), ns))
			default:
				v.a.flash(colOK, fmt.Sprintf("%d node(s) in %s; infi9 reads pods only for their Secret/ConfigMap references", v.count, ns))
			}
		}, nil
	}, nil)
}

func (v *xrayView) render(trees []*kube.TreeNode) {
	prev := v.nodes[v.tv.GetCurrentNode()]
	v.nodes = map[*tview.TreeNode]*kube.Node{}
	v.texts = map[*tview.TreeNode][2]string{}
	v.count = 0
	sel := tcell.StyleDefault.Background(colCursorBg).Foreground(colCursorFg)
	rootText := fmt.Sprintf("%sNamespace %s%s", tag(colInfoLabel), tag(colInfoValue), tview.Escape(v.ns))
	root := tview.NewTreeNode(rootText).SetSelectable(true).SetSelectedTextStyle(sel)
	v.texts[root] = [2]string{rootText, "Namespace " + tview.Escape(v.ns)}
	var current *tview.TreeNode
	var add func(parent *tview.TreeNode, t *kube.TreeNode)
	add = func(parent *tview.TreeNode, t *kube.TreeNode) {
		colored := xrayText(t)
		n := tview.NewTreeNode(colored).SetSelectable(true).SetSelectedTextStyle(sel)
		v.nodes[n] = t.Node
		v.texts[n] = [2]string{colored, stripTags(colored)}
		v.count++
		if prev != nil && prev.Key == t.Node.Key && current == nil {
			current = n
		}
		parent.AddChild(n)
		for _, c := range t.Children {
			add(n, c)
		}
	}
	for _, t := range trees {
		add(root, t)
	}
	v.loaded = true
	v.tv.SetRoot(root)
	if current == nil {
		current = root
	}
	v.sel = nil
	v.tv.SetCurrentNode(current)
	v.highlight(current)
	v.setTitle("")
}

// highlight shows the selected node as plain text and restores the last one.
func (v *xrayView) highlight(n *tview.TreeNode) {
	if t, ok := v.texts[v.sel]; ok && v.sel != n {
		v.sel.SetText(t[0])
	}
	if t, ok := v.texts[n]; ok {
		n.SetText(t[1])
	}
	v.sel = n
}

// xrayText is one tree line: kind, name, status and what it carries.
func xrayText(t *kube.TreeNode) string {
	n := t.Node
	kindCol, nameCol := colInfoLabel, colRow
	switch {
	case n.Res == nil && n.Pods == 0: // Secret / ConfigMap
		kindCol, nameCol = colDim, colInfoValue
	case n.Res == nil:
		kindCol = colTitle
	}
	out := fmt.Sprintf("%s%s %s%s", tag(kindCol), tview.Escape(n.Kind), tag(nameCol), tview.Escape(n.Ref()))
	if t.Repeat {
		return out + "  " + tag(colDim) + "↑ shown above"
	}
	if n.Status != "" {
		col := colOK
		switch n.Health {
		case kube.Failing:
			col = colErr
		case kube.Pending:
			col = colWarn
		}
		out += "  " + tag(col) + tview.Escape(n.Status)
	} else if n.Health == kube.Failing {
		out += "  " + tag(colErr) + "from a failing resource"
	}
	detail := n.Detail
	if n.Res != nil && n.Health != kube.Healthy && n.Res.Message != "" {
		detail = strings.TrimSpace(detail + "  " + n.Res.Message)
	}
	if detail != "" {
		out += "  " + tag(colDim) + tview.Escape(oneLine(detail, 110))
	}
	return out
}

// newXrayNamespacesView lists the namespaces with Infisical resources.
func newXrayNamespacesView(a *App) *tableView {
	v := newTableView(a, "namespaces", "Namespaces")
	v.t.setScope(pick(a.kubeContext(), "current context"))
	v.t.setColumns(column{name: "NAMESPACE"}, column{name: "RESOURCES", right: true}, column{name: "FAILING", right: true},
		column{name: "PENDING", right: true}, column{name: "USES", expand: 1})
	open := func() {
		if r, ok := v.t.selected(); ok {
			a.push(newXrayView(a, r.key))
		}
	}
	v.acts = []action{
		keyAct(tcell.KeyEnter, "enter", "Flowchart (xray)", open),
		runeAct('t', "Flowchart (xray)", open),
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
			v.t.setScope(pick(res.Context, "current context"))
			var rows []row
			for _, n := range kube.Namespaces(res.Resources) {
				c := tcell.Color(0)
				switch {
				case n.Failing > 0:
					c = colErr
				case n.Pending > 0:
					c = colWarn
				}
				rows = append(rows, row{key: n.Name, color: c, cells: []string{n.Name, fmt.Sprint(n.Resources), fmt.Sprint(n.Failing), fmt.Sprint(n.Pending), strings.Join(n.Kinds, ", ")}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

// stripTags removes our color tags (tag(c) = "[name]") but keeps escaped
// text: tview.Escape writes "[x[]" for a literal "[x]".
func stripTags(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '[' {
			if j := strings.IndexByte(s[i:], ']'); j > 0 && !strings.HasSuffix(s[i:i+j], "[") {
				i += j
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
