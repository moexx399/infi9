package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/moexx399/infi9/internal/config"
	"github.com/moexx399/infi9/internal/kube"
	"github.com/moexx399/infi9/internal/termtext"
	"golang.org/x/term"
)

const xrayUsage = `Usage:
  infi9 xray --namespace NS [flags]   print a namespace's Infisical flows and problems
  infi9 xray NS [flags]               same
  infi9 xray                          list the namespaces that use Infisical

Flags:
  -n, --namespace NS   namespace to draw
  --kube-context C     kubeconfig context (default: kubernetes.context, then kubectl's current)
  --format FMT         flow (default: left-to-right flowchart), tree, mermaid, svg or json
  --color WHEN         auto (default), always or never (NO_COLOR is honored)
  --demo               run against the built-in demo cluster
  --exit-zero          always exit 0 (default: 0 no problems, 1 warning, 2 critical, 3 error)

Needs only kubectl access, no Infisical credentials. The flowchart is often
wider than the terminal: pipe it to "less -S", or use --format tree.
`

type xrayFlags struct {
	namespace, kubeCtx, format, color string
	demo, exitZero                    bool
}

// runXray implements `infi9 xray`. It returns the process exit code.
func runXray(args []string, stdout io.Writer) (int, error) {
	var f xrayFlags
	fs := flag.NewFlagSet("xray", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&f.namespace, "namespace", "", "")
	fs.StringVar(&f.namespace, "n", "", "")
	fs.StringVar(&f.kubeCtx, "kube-context", "", "")
	fs.StringVar(&f.format, "format", "flow", "")
	fs.StringVar(&f.color, "color", "auto", "")
	fs.BoolVar(&f.demo, "demo", false, "")
	fs.BoolVar(&f.exitZero, "exit-zero", false, "")
	// Flags may follow the namespace: parse, take one positional, repeat.
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				fmt.Fprint(stdout, xrayUsage)
				return 0, nil
			}
			return 3, fmt.Errorf("%v\n\n%s", err, xrayUsage)
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	switch {
	case len(pos) > 1:
		return 3, fmt.Errorf("one namespace at a time (got %s)", strings.Join(pos, ", "))
	case len(pos) == 1 && f.namespace != "" && pos[0] != f.namespace:
		return 3, fmt.Errorf("namespace given twice: %s and %s", pos[0], f.namespace)
	case len(pos) == 1:
		f.namespace = pos[0]
	}
	switch f.format {
	case "flow", "tree", "mermaid", "svg", "json":
	default:
		return 3, fmt.Errorf("unknown --format %q (flow, tree, mermaid, svg or json)", f.format)
	}
	color, err := useColor(f.color, stdout)
	if err != nil {
		return 3, err
	}

	var l kube.Lister
	if f.demo {
		l = kube.DemoCluster(f.kubeCtx)
	} else {
		cfg, err := config.Load(config.DefaultPath())
		if err != nil {
			return 3, err
		}
		l = kubeLister(cfg, f.kubeCtx)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	now := time.Now()
	if f.namespace == "" {
		res, err := kube.Fetch(ctx, l, now)
		if err != nil {
			return 3, err
		}
		return 0, writeNamespaces(stdout, res, f.format)
	}
	res, g, notes, err := kube.Inspect(ctx, l, f.namespace, now)
	if err != nil {
		return 3, err
	}
	x := xrayOut{ctx: pick(res.Context, "current context"), ns: f.namespace, g: g, notes: notes, color: color}
	if err := x.write(stdout, f.format); err != nil {
		return 3, err
	}
	if f.exitZero {
		return 0, nil
	}
	code := 0
	for _, p := range g.Problems(f.namespace) {
		switch p.Problem.Sev {
		case kube.SevCrit:
			code = 2
		case kube.SevWarn:
			code = max(code, 1)
		}
	}
	return code, nil
}

func pick(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func useColor(when string, w io.Writer) (bool, error) {
	switch when {
	case "always":
		return true, nil
	case "never":
		return false, nil
	case "auto", "":
		if os.Getenv("NO_COLOR") != "" {
			return false, nil
		}
		f, ok := w.(*os.File)
		return ok && term.IsTerminal(int(f.Fd())), nil
	}
	return false, fmt.Errorf("unknown --color %q (auto, always or never)", when)
}

func writeNamespaces(w io.Writer, res kube.Result, format string) error {
	ns := kube.Namespaces(res.Resources)
	if format == "json" {
		return termtext.WriteJSON(w, map[string]any{"context": res.Context, "namespaces": ns}, "")
	}
	cluster := termtext.Clean(pick(res.Context, "the current context"))
	if len(ns) == 0 {
		_, err := fmt.Fprintf(w, "No Infisical resources in %s.\n", cluster)
		return err
	}
	fmt.Fprintf(w, "Namespaces using Infisical in %s (infi9 xray NAMESPACE draws one):\n\n", cluster)
	width := len("NAMESPACE")
	for _, n := range ns {
		width = max(width, len(n.Name))
	}
	fmt.Fprintf(w, "%-*s  %9s  %7s  %7s  %s\n", width, "NAMESPACE", "RESOURCES", "FAILING", "PENDING", "USES")
	for _, n := range ns {
		fmt.Fprintf(w, "%-*s  %9d  %7d  %7d  %s\n", width, termtext.Clean(n.Name), n.Resources, n.Failing, n.Pending, termtext.Clean(strings.Join(n.Kinds, ", ")))
	}
	return nil
}

type xrayOut struct {
	ctx, ns string
	g       *kube.Graph
	notes   kube.Notes
	color   bool
}

// ANSI colors (16-color palette, so terminal themes apply).
const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[90m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiBlue   = "\x1b[34m"
	ansiCyan   = "\x1b[36m"
)

// paint cleans s, which may come from the cluster, and colors it.
func (x *xrayOut) paint(code, s string) string {
	s = termtext.Clean(s)
	if !x.color || code == "" {
		return s
	}
	return code + s + ansiReset
}

func healthANSI(h kube.Health, ok string) string {
	switch h {
	case kube.Failing:
		return ansiRed
	case kube.Pending:
		return ansiYellow
	}
	return ok
}

func sevANSI(sev int) string {
	return map[int]string{kube.SevCrit: ansiRed, kube.SevWarn: ansiYellow, kube.SevInfo: ansiDim}[sev]
}

func sevName(sev int) string {
	return map[int]string{kube.SevCrit: "critical", kube.SevWarn: "warning", kube.SevInfo: "note"}[sev]
}

func (x *xrayOut) write(w io.Writer, format string) error {
	L := x.g.Flow(x.ns)
	switch format {
	case "mermaid":
		_, err := io.WriteString(w, termtext.CleanLines(x.g.Mermaid(x.ns)))
		return err
	case "svg":
		_, err := io.WriteString(w, termtext.CleanLines(L.SVG(x.ctx+" / "+x.ns)))
		return err
	case "json":
		return x.writeJSON(w, L)
	}
	var b strings.Builder
	b.WriteString(x.paint(ansiBold, fmt.Sprintf("xray %s / %s", x.ctx, x.ns)))
	b.WriteString(x.paint(ansiDim, fmt.Sprintf("  %d node(s)", len(L.Real))) + "\n\n")
	if len(L.Real) == 0 {
		b.WriteString("Nothing in namespace " + termtext.Clean(x.ns) + " uses Infisical.\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	if format == "tree" {
		x.tree(&b)
	} else {
		x.flow(&b, L)
	}
	x.problems(&b)
	_, err := io.WriteString(w, b.String())
	return err
}

// flow draws the flowchart with box borders and status colored by health.
func (x *xrayOut) flow(b *strings.Builder, L *kube.Layout) {
	for _, row := range L.Render() {
		var line strings.Builder
		cur := ""
		set := func(code string) {
			if !x.color || code == cur {
				return
			}
			if cur != "" {
				line.WriteString(ansiReset)
			}
			line.WriteString(code)
			cur = code
		}
		end := len(row)
		for end > 0 && row[end-1].Kind == kube.CellEmpty {
			end--
		}
		for _, c := range row[:end] {
			code := ""
			if c.Box >= 0 {
				n := L.Boxes[c.Box].Node
				switch c.Kind {
				case kube.CellBorder:
					code = healthANSI(n.Health, map[int]string{kube.ClassResource: ansiBlue, kube.ClassData: ansiDim, kube.ClassConsumer: ansiCyan}[n.Class])
				case kube.CellKind:
					code = ansiBold
				case kube.CellStatus:
					code = healthANSI(n.Health, ansiGreen)
				case kube.CellDetail:
					code = ansiDim
				case kube.CellProblem:
					code = sevANSI(n.Worst())
				}
			} else if c.Kind == kube.CellEdge || c.Kind == kube.CellArrow {
				code = ansiDim
			}
			set(code)
			line.WriteRune(termtext.Rune(c.R))
		}
		set("")
		b.WriteString(line.String() + "\n")
	}
}

// tree draws the indented tree (narrow terminals).
func (x *xrayOut) tree(b *strings.Builder) {
	var walk func(t *kube.TreeNode, prefix string, last bool, depth int)
	walk = func(t *kube.TreeNode, prefix string, last bool, depth int) {
		n := t.Node
		branch, next := "", ""
		if depth > 0 {
			branch, next = "├── ", "│   "
			if last {
				branch, next = "└── ", "    "
			}
		}
		line := x.paint(ansiDim, prefix+branch) + x.paint(ansiBold, n.Kind) + " " + termtext.Clean(n.Ref())
		switch {
		case t.Repeat:
			line += x.paint(ansiDim, "  ↑ shown above")
		default:
			if n.Status != "" {
				line += "  " + x.paint(healthANSI(n.Health, ansiGreen), n.Status)
			}
			detail := n.Detail
			if n.Res != nil && n.Health != kube.Healthy && n.Res.Message != "" {
				detail = strings.TrimSpace(detail + "  " + n.Res.Message)
			}
			if detail != "" {
				line += "  " + x.paint(ansiDim, detail)
			}
			for _, p := range n.Problems {
				line += "  " + x.paint(sevANSI(p.Sev), "⚠ "+p.Text)
			}
		}
		b.WriteString(line + "\n")
		if t.Repeat {
			return
		}
		for i, c := range t.Children {
			walk(c, prefix+next, i == len(t.Children)-1, depth+1)
		}
	}
	for _, t := range x.g.Tree(x.ns) {
		walk(t, "", true, 0)
	}
}

func (x *xrayOut) problems(b *strings.Builder) {
	ps := x.g.Problems(x.ns)
	b.WriteString("\n")
	if len(ps) == 0 {
		b.WriteString(x.paint(ansiGreen, "No problems found.") + "\n")
	} else {
		b.WriteString(x.paint(ansiBold, fmt.Sprintf("Problems (%d)", len(ps))) + "\n")
		for _, p := range ps {
			fmt.Fprintf(b, "  %s %s %s: %s\n", x.paint(sevANSI(p.Problem.Sev), fmt.Sprintf("%-8s", sevName(p.Problem.Sev))), termtext.Clean(p.Node.Kind), termtext.Clean(p.Node.Ref()), termtext.Clean(p.Problem.Text))
		}
	}
	for _, n := range x.noteLines() {
		b.WriteString(x.paint(ansiDim, n) + "\n")
	}
}

// noteLines say which checks could not run.
func (x *xrayOut) noteLines() []string {
	var out []string
	if x.notes.Pods != nil {
		out = append(out, "pods not readable, workloads not shown: "+firstLine(x.notes.Pods.Error()))
	} else if x.notes.Workloads != nil {
		out = append(out, "reload check off: workloads not readable")
	}
	switch {
	case errors.Is(x.notes.SecretMeta, kube.ErrSecretMetadataOff):
		out = append(out, "stale-pod check off (set kubernetes.secretMetadata: true to enable)")
	case x.notes.SecretMeta != nil:
		out = append(out, "stale-pod check off: Secret metadata not readable")
	}
	return out
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return s
}

func (x *xrayOut) writeJSON(w io.Writer, L *kube.Layout) error {
	type problem struct {
		Severity string `json:"severity"`
		Node     string `json:"node,omitempty"`
		Text     string `json:"text"`
	}
	type node struct {
		Key       string    `json:"key"`
		Kind      string    `json:"kind"`
		Namespace string    `json:"namespace,omitempty"`
		Name      string    `json:"name"`
		Class     string    `json:"class"`
		Health    string    `json:"health"`
		Status    string    `json:"status,omitempty"`
		Detail    string    `json:"detail,omitempty"`
		Problems  []problem `json:"problems,omitempty"`
	}
	type edge struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	out := struct {
		Context   string    `json:"context"`
		Namespace string    `json:"namespace"`
		Nodes     []node    `json:"nodes"`
		Edges     []edge    `json:"edges"`
		Problems  []problem `json:"problems"`
		Notes     []string  `json:"notes,omitempty"`
	}{Context: x.ctx, Namespace: x.ns, Nodes: []node{}, Edges: []edge{}, Problems: []problem{}, Notes: x.noteLines()}
	for _, i := range L.Real {
		n := L.Boxes[i].Node
		nd := node{Key: n.Key, Kind: n.Kind, Namespace: n.Namespace, Name: n.Name, Status: n.Status, Detail: n.Detail,
			Class:  map[int]string{kube.ClassResource: "resource", kube.ClassData: "data", kube.ClassConsumer: "consumer"}[n.Class],
			Health: map[kube.Health]string{kube.Healthy: "healthy", kube.Pending: "pending", kube.Failing: "failing"}[n.Health]}
		for _, p := range n.Problems {
			nd.Problems = append(nd.Problems, problem{Severity: sevName(p.Sev), Text: p.Text})
		}
		out.Nodes = append(out.Nodes, nd)
	}
	for _, e := range L.Edges {
		out.Edges = append(out.Edges, edge{L.Boxes[e.From].Node.Key, L.Boxes[e.To].Node.Key})
	}
	sort.Slice(out.Edges, func(i, j int) bool {
		if out.Edges[i].From != out.Edges[j].From {
			return out.Edges[i].From < out.Edges[j].From
		}
		return out.Edges[i].To < out.Edges[j].To
	})
	for _, p := range x.g.Problems(x.ns) {
		out.Problems = append(out.Problems, problem{Severity: sevName(p.Problem.Sev), Node: p.Node.Key, Text: p.Problem.Text})
	}
	return termtext.WriteJSON(w, out, "  ")
}
