package ui

import (
	"context"
	"errors"
	"fmt"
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
	v.pages.AddPage("flow", v.flow, true, true)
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
			kubeDescribe(a, *n.Res)
		case n.Pods > 0:
			msg := fmt.Sprintf("%s %s: %d of %d pod(s) ready", n.Kind, n.Ref(), n.Ready, n.Pods)
			if n.Detail != "" {
				msg += " (" + n.Detail + ")"
			}
			a.flash(colFlashInfo, msg)
		default:
			a.flash(colFlashInfo, fmt.Sprintf("%s %s: written by the resource above; infi9 never reads Secret or ConfigMap contents", n.Kind, n.Ref()))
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
		runeAct('n', "Namespaces", func() { a.push(newXrayNamespacesView(a)) }),
	}
	v.acts[5].label = "space"
	return v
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
		res, err := kube.Fetch(ctx, l, time.Now())
		if err != nil {
			return nil, err
		}
		var pods []kube.Pod
		var podErr error
		if pl, ok := l.(kube.PodLister); ok {
			var data []byte
			if data, podErr = pl.ListPods(ctx, ns); podErr == nil {
				pods, podErr = kube.ParsePods(data)
			}
		} else {
			podErr = errors.New("this cluster reader cannot list pods")
		}
		graph := kube.BuildGraph(res.Resources, pods)
		tree := graph.Tree(ns)
		flow := graph.Flow(ns)
		return func() {
			if g != v.gen {
				return
			}
			v.ctx = res.Context
			v.graph = graph
			v.flow.set(flow)
			v.render(tree)
			switch {
			case podErr != nil:
				v.a.flash(colWarn, "pods not readable, workloads not shown: "+oneLine(podErr.Error(), 90))
			case len(tree) == 0:
				v.a.flash(colFlashInfo, "nothing in namespace "+ns+" uses Infisical")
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
		keyAct(tcell.KeyEnter, "enter", "Tree (xray)", open),
		runeAct('t', "Tree (xray)", open),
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
