package ui

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/moexx399/infi9/internal/kube"
	"github.com/rivo/tview"
)

// switchKubeContext points :k8s and :xray at another kubeconfig context.
func (a *App) switchKubeContext(name string) {
	if a.opts.KubeFor == nil {
		a.flash(colWarn, "switching clusters is not available")
		return
	}
	a.opts.Kube = a.opts.KubeFor(name)
	a.flash(colOK, "Kubernetes cluster: "+name)
	a.resetStack(newKubeView(a, nil))
}

// newKubeContextsView lists kubeconfig contexts and, for the configured
// clusters (kubernetes.context and kubernetes.contexts), their health.
func newKubeContextsView(a *App) *tableView {
	v := newTableView(a, "clusters", "Clusters")
	v.t.setScope("kubeconfig")
	v.t.setColumns(column{name: "CONTEXT"}, column{name: "CURRENT"}, column{name: "IN PULSE"}, column{name: "RESOURCES", right: true},
		column{name: "FAILING", right: true}, column{name: "PENDING", right: true}, column{name: "NOTE", expand: 1})
	use := func() {
		if r, ok := v.t.selected(); ok {
			a.switchKubeContext(r.key)
		}
	}
	v.acts = []action{
		keyAct(tcell.KeyEnter, "enter", "Use", use),
		runeAct('u', "Use", use),
	}
	v.fetch = func(ctx context.Context, _ infisical.API) (func(), error) {
		current := a.kubeContext()
		configured := map[string]kube.Lister{}
		for _, l := range a.kubeClusters() {
			configured[l.Context()] = l
		}
		names := map[string]bool{}
		for n := range configured {
			names[n] = true
		}
		if cl, ok := a.opts.Kube.(kube.ContextLister); ok {
			list, err := cl.Contexts(ctx)
			if err != nil && len(names) == 0 {
				return nil, err
			}
			for _, n := range list {
				names[n] = true
			}
		}
		type health struct {
			res, failing, pending int
			err                   error
		}
		hs := map[string]health{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		for n, l := range configured {
			wg.Add(1)
			go func() {
				defer wg.Done()
				h := health{}
				res, err := kube.Fetch(ctx, l, time.Now())
				h.err = err
				for _, r := range res.Resources {
					h.res++
					switch r.Health {
					case kube.Failing:
						h.failing++
					case kube.Pending:
						h.pending++
					}
				}
				mu.Lock()
				hs[n] = h
				mu.Unlock()
			}()
		}
		wg.Wait()
		sorted := make([]string, 0, len(names))
		for n := range names {
			if n != "" {
				sorted = append(sorted, n)
			}
		}
		sort.Strings(sorted)
		return func() {
			var rows []row
			for _, n := range sorted {
				cur := map[bool]string{true: "*"}[n == current]
				_, inPulse := configured[n]
				r := row{key: n, cells: []string{n, cur, map[bool]string{true: "yes"}[inPulse], "", "", "", ""}}
				if h, ok := hs[n]; ok {
					if h.err != nil {
						r.cells[6] = oneLine(h.err.Error(), 80)
						r.color = colDim
					} else {
						r.cells[3], r.cells[4], r.cells[5] = fmt.Sprint(h.res), fmt.Sprint(h.failing), fmt.Sprint(h.pending)
						switch {
						case h.failing > 0:
							r.color = colErr
						case h.pending > 0:
							r.color = colWarn
						}
					}
				} else {
					r.cells[6] = "not in kubernetes.contexts: not checked"
				}
				rows = append(rows, r)
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

// kubeClusters returns the clusters :pulse and :kctx check.
func (a *App) kubeClusters() []kube.Lister {
	if len(a.opts.KubeClusters) > 0 {
		return a.opts.KubeClusters
	}
	if a.opts.Kube != nil {
		return []kube.Lister{a.opts.Kube}
	}
	return nil
}

// problemLines writes a node's problems into describe fields.
func problemLines(f *fields, n *kube.Node) {
	if n == nil || len(n.Problems) == 0 {
		return
	}
	f.section("Problems")
	for _, p := range n.Problems {
		f.addColored(problemLabel(p.Sev), p.Text, problemColor(p.Sev))
	}
}

func problemLabel(sev int) string {
	return map[int]string{kube.SevCrit: "Critical", kube.SevWarn: "Warning", kube.SevInfo: "Note"}[sev]
}

func problemColor(sev int) tcell.Color {
	return map[int]tcell.Color{kube.SevCrit: colErr, kube.SevWarn: colWarn, kube.SevInfo: colDim}[sev]
}

// eventsSection loads events into an info view (async) and renders them.
type eventsSection struct {
	events []kube.Event
	err    error
	loaded bool
}

func (e *eventsSection) load(a *App, iv *infoView, targets [][2]string, namespace string) {
	g, ok := a.opts.Kube.(kube.Getter)
	if !ok {
		e.loaded, e.err = true, fmt.Errorf("not available")
		return
	}
	a.load(func(ctx context.Context, _ infisical.API) (func(), error) {
		var all []kube.Event
		var firstErr error
		for _, t := range targets {
			ev, err := kube.EventsFor(ctx, g, t[0], namespace, t[1])
			if err != nil && firstErr == nil {
				firstErr = err
			}
			all = append(all, ev...)
		}
		sort.SliceStable(all, func(i, j int) bool { return all[i].Last.After(all[j].Last) })
		return func() {
			e.events, e.loaded = all, true
			if len(all) == 0 {
				e.err = firstErr
			}
			iv.refresh()
		}, nil
	}, nil)
}

func (e *eventsSection) render(f *fields) {
	f.section("Events")
	switch {
	case !e.loaded:
		f.raw(tag(colDim) + "loading…")
	case e.err != nil:
		f.raw(tag(colDim) + "not readable: " + tview.Escape(oneLine(e.err.Error(), 100)))
	case len(e.events) == 0:
		f.raw(tag(colDim) + "none (Kubernetes keeps events for about an hour)")
	}
	for i, ev := range e.events {
		if i == 10 {
			f.raw(tag(colDim) + fmt.Sprintf("… %d more", len(e.events)-10))
			break
		}
		c := colInfoValue
		if ev.Type == "Warning" {
			c = colWarn
		}
		count := ""
		if ev.Count > 1 {
			count = fmt.Sprintf(" ×%d", ev.Count)
		}
		obj := ""
		if ev.Kind == "Pod" {
			obj = ev.Name + ": "
		}
		f.raw(fmt.Sprintf("%s%-8s %s%-18s %s%s%s", tag(colDim), age(ev.Last), tag(c), tview.Escape(ev.Reason+count), tag(colInfoValue), tview.Escape(obj), tview.Escape(ev.Message)))
	}
}

// nodeDescribe describes a Secret, ConfigMap, workload or Ingress in the
// chart: what writes and uses it, its problems and (workloads) events.
func nodeDescribe(a *App, g *kube.Graph, n *kube.Node) {
	iv := newInfoView(a, "describe", fmt.Sprintf("%s%s%s(%s)", tag(colTitle), n.Kind, tag(colTitleScope), tview.Escape(n.Ref())))
	var ev eventsSection
	iv.render = func() string {
		f := newFields()
		f.add("Kind", n.Kind)
		f.add("Namespace", n.Namespace)
		f.add("Name", n.Name)
		if n.Status != "" {
			f.addColored("Status", n.Status, pickColor(healthColor(n.Health, colOK), colOK))
		}
		if n.Detail != "" && n.Class == kube.ClassConsumer {
			f.add("Reason", n.Detail)
		}
		in, out := g.Neighbors(n.Key)
		for i, k := range in {
			f.add(map[bool]string{true: map[bool]string{true: "Uses", false: "Written by"}[n.Class == kube.ClassConsumer]}[i == 0], g.Nodes[k].Kind+" "+g.Nodes[k].Ref()+usage(n, k))
		}
		for i, k := range out {
			f.add(map[bool]string{true: "Used by"}[i == 0], g.Nodes[k].Kind+" "+g.Nodes[k].Ref()+usage(g.Nodes[k], n.Key))
		}
		if n.Class == kube.ClassData {
			switch {
			case n.Missing:
				f.addColored("Exists", "no", colErr)
			case !n.Updated.IsZero():
				f.add("Last changed", fmtTime(n.Updated)+"  ("+age(n.Updated)+" ago)")
			}
			f.addColored("Contents", "never read by infi9", colDim)
		}
		if n.Class == kube.ClassConsumer && n.Pods > 0 {
			f.add("Pods", strings.Join(n.PodNames, ", "))
			if !n.Started.IsZero() {
				f.add("Oldest start", fmtTime(n.Started)+"  ("+age(n.Started)+" ago)")
			}
			if w := n.Workload; w != nil {
				reload := "none: env values change only when pods restart"
				if w.Annotations[kube.AutoReloadAnnotation] == "true" {
					reload = kube.AutoReloadAnnotation + " (Infisical operator)"
				}
				for k, v := range w.Annotations {
					if strings.Contains(k, "reloader.stakater.com") {
						reload = "Reloader " + k + "=" + v
					}
				}
				f.add("Reload", reload)
			}
		}
		problemLines(f, n)
		if n.Class == kube.ClassConsumer {
			ev.render(f)
		}
		return f.b.String()
	}
	if n.Class == kube.ClassConsumer {
		iv.load = func() {
			targets := [][2]string{{n.Kind, n.Name}}
			for i, p := range n.PodNames {
				if i == 5 {
					break
				}
				targets = append(targets, [2]string{"Pod", p})
			}
			ev.load(a, iv, targets, n.Namespace)
		}
	}
	a.push(iv)
}

func usage(consumer *kube.Node, dataKey string) string {
	switch consumer.Uses[dataKey] {
	case "env":
		return "  (env)"
	case "volume":
		return "  (mounted)"
	case "tls":
		return "  (TLS)"
	}
	return ""
}
