package kube

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// PodLister lists pods in a namespace ("" = all) as `kubectl get pods -o json`.
type PodLister interface {
	ListPods(ctx context.Context, namespace string) ([]byte, error)
}

// PodArgs are the kubectl arguments for listing pods.
func (k *Kubectl) PodArgs(namespace string) []string {
	args := []string{}
	if k.KubeCtx != "" {
		args = append(args, "--context", k.KubeCtx)
	}
	args = append(args, "get", "pods", "-o", "json", "--request-timeout=20s")
	if namespace != "" {
		args = append(args, "--namespace", namespace)
	} else {
		args = append(args, "--all-namespaces")
	}
	return args
}

// ListPods implements PodLister.
func (k *Kubectl) ListPods(ctx context.Context, namespace string) ([]byte, error) {
	return k.run(ctx, k.PodArgs(namespace))
}

// Pod is what infi9 keeps of a pod: which Secrets and ConfigMaps it mounts
// or reads into env, and its owner. Everything else in the pod spec,
// including literal env values, is discarded while decoding.
type Pod struct {
	Namespace  string
	Name       string
	Workload   string // Kind/name of the owning workload (Deployment, StatefulSet...), or Pod/name
	Ready      bool
	Reason     string // e.g. CrashLoopBackOff, CreateContainerConfigError
	Secrets    []string
	ConfigMaps []string
}

type podJSON struct {
	Metadata struct {
		Namespace       string            `json:"namespace"`
		Name            string            `json:"name"`
		Labels          map[string]string `json:"labels"`
		OwnerReferences []struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		Containers          []containerJSON `json:"containers"`
		InitContainers      []containerJSON `json:"initContainers"`
		EphemeralContainers []containerJSON `json:"ephemeralContainers"`
		ImagePullSecrets    []struct {
			Name string `json:"name"`
		} `json:"imagePullSecrets"`
		Volumes []struct {
			Secret *struct {
				SecretName string `json:"secretName"`
			} `json:"secret"`
			ConfigMap *struct {
				Name string `json:"name"`
			} `json:"configMap"`
			Projected *struct {
				Sources []struct {
					Secret *struct {
						Name string `json:"name"`
					} `json:"secret"`
					ConfigMap *struct {
						Name string `json:"name"`
					} `json:"configMap"`
				} `json:"sources"`
			} `json:"projected"`
		} `json:"volumes"`
	} `json:"spec"`
	Status struct {
		Phase      string `json:"phase"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
		ContainerStatuses []struct {
			State struct {
				Waiting *struct {
					Reason string `json:"reason"`
				} `json:"waiting"`
			} `json:"state"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

// containerJSON deliberately has no field for env values.
type containerJSON struct {
	Env []struct {
		ValueFrom *struct {
			SecretKeyRef *struct {
				Name string `json:"name"`
			} `json:"secretKeyRef"`
			ConfigMapKeyRef *struct {
				Name string `json:"name"`
			} `json:"configMapKeyRef"`
		} `json:"valueFrom"`
	} `json:"env"`
	EnvFrom []struct {
		SecretRef *struct {
			Name string `json:"name"`
		} `json:"secretRef"`
		ConfigMapRef *struct {
			Name string `json:"name"`
		} `json:"configMapRef"`
	} `json:"envFrom"`
}

// ParsePods reads `kubectl get pods -o json`.
func ParsePods(data []byte) ([]Pod, error) {
	var list struct {
		Items []podJSON `json:"items"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("pods: %w", err)
	}
	out := make([]Pod, 0, len(list.Items))
	for _, it := range list.Items {
		p := Pod{Namespace: it.Metadata.Namespace, Name: it.Metadata.Name, Workload: "Pod/" + it.Metadata.Name}
		if len(it.Metadata.OwnerReferences) > 0 {
			o := it.Metadata.OwnerReferences[0]
			p.Workload = o.Kind + "/" + o.Name
			// ReplicaSet <deployment>-<pod-template-hash> belongs to a Deployment.
			if hash := it.Metadata.Labels["pod-template-hash"]; o.Kind == "ReplicaSet" && hash != "" && strings.HasSuffix(o.Name, "-"+hash) {
				p.Workload = "Deployment/" + strings.TrimSuffix(o.Name, "-"+hash)
			}
		}
		secrets, cms := map[string]bool{}, map[string]bool{}
		for _, cs := range [][]containerJSON{it.Spec.Containers, it.Spec.InitContainers, it.Spec.EphemeralContainers} {
			for _, c := range cs {
				for _, e := range c.Env {
					if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
						secrets[e.ValueFrom.SecretKeyRef.Name] = true
					}
					if e.ValueFrom != nil && e.ValueFrom.ConfigMapKeyRef != nil {
						cms[e.ValueFrom.ConfigMapKeyRef.Name] = true
					}
				}
				for _, e := range c.EnvFrom {
					if e.SecretRef != nil {
						secrets[e.SecretRef.Name] = true
					}
					if e.ConfigMapRef != nil {
						cms[e.ConfigMapRef.Name] = true
					}
				}
			}
		}
		for _, ps := range it.Spec.ImagePullSecrets {
			secrets[ps.Name] = true
		}
		for _, v := range it.Spec.Volumes {
			if v.Secret != nil {
				secrets[v.Secret.SecretName] = true
			}
			if v.ConfigMap != nil {
				cms[v.ConfigMap.Name] = true
			}
			if v.Projected != nil {
				for _, src := range v.Projected.Sources {
					if src.Secret != nil {
						secrets[src.Secret.Name] = true
					}
					if src.ConfigMap != nil {
						cms[src.ConfigMap.Name] = true
					}
				}
			}
		}
		p.Secrets, p.ConfigMaps = sortedKeys(secrets), sortedKeys(cms)
		for _, c := range it.Status.Conditions {
			if c.Type == "Ready" {
				p.Ready = c.Status == "True"
			}
		}
		for _, cs := range it.Status.ContainerStatuses {
			if w := cs.State.Waiting; w != nil && w.Reason != "" && p.Reason == "" {
				p.Reason = w.Reason
			}
		}
		if p.Reason == "" && !p.Ready {
			p.Reason = it.Status.Phase
		}
		out = append(out, p)
	}
	return out, nil
}

func sortedKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Node is one box in the graph: an Infisical-related resource, a Secret or
// ConfigMap it writes or reads, or a workload using one.
type Node struct {
	Key       string // Kind/namespace/name (resources use Resource.Key)
	Kind      string // label: StaticSecret, Secret, Deployment...
	Namespace string
	Name      string
	Health    Health
	Status    string
	Detail    string
	Res       *Resource // nil for Secrets, ConfigMaps and workloads
	Pods      int       // workloads
	Ready     int
}

// Ref is namespace/name or name.
func (n *Node) Ref() string {
	if n.Namespace == "" {
		return n.Name
	}
	return n.Namespace + "/" + n.Name
}

// Graph links Infisical resources to the Secrets they write, the resources
// that read those, and the workloads that use them.
type Graph struct {
	Nodes    map[string]*Node
	children map[string][]string
	parents  map[string][]string
}

func (g *Graph) edge(from, to string) {
	if from == to || contains(g.children[from], to) {
		return
	}
	g.children[from] = append(g.children[from], to)
	g.parents[to] = append(g.parents[to], from)
}

// objNode returns the node of a Secret/ConfigMap, creating it.
func (g *Graph) objNode(kind, ref string) string {
	ns, name, _ := strings.Cut(ref, "/")
	key := kind + "/" + ns + "/" + name
	if g.Nodes[key] == nil {
		g.Nodes[key] = &Node{Key: key, Kind: kind, Namespace: ns, Name: name, Health: Healthy}
	}
	return key
}

// BuildGraph builds the graph from Fetch's resources and (optionally) pods.
func BuildGraph(resources []Resource, pods []Pod) *Graph {
	g := &Graph{Nodes: map[string]*Node{}, children: map[string][]string{}, parents: map[string][]string{}}
	for i := range resources {
		r := &resources[i]
		g.Nodes[r.Key()] = &Node{Key: r.Key(), Kind: r.Kind.Short, Namespace: r.Namespace, Name: r.Name, Health: r.Health, Status: r.Status, Detail: nodeDetail(r), Res: r}
	}
	for i := range resources {
		r := &resources[i]
		for _, p := range r.Parents {
			if kind, ref, ok := strings.Cut(p, "/"); ok && (kind == "Secret" || kind == "ConfigMap") {
				g.edge(g.objNode(kind, ref), r.Key())
				continue
			}
			if g.Nodes[p] != nil {
				g.edge(p, r.Key())
			}
		}
		for _, t := range r.Targets {
			kind, ref, ok := strings.Cut(t, " ")
			if !ok || strings.Contains(ref, " ") || (kind != "Secret" && kind != "ConfigMap") {
				continue // "from Secret ..." (pushes) are parents, not outputs
			}
			g.edge(r.Key(), g.objNode(kind, ref))
		}
	}
	for _, p := range pods {
		uses := map[string]bool{}
		for _, s := range p.Secrets {
			if g.Nodes["Secret/"+p.Namespace+"/"+s] != nil {
				uses["Secret/"+p.Namespace+"/"+s] = true
			}
		}
		for _, c := range p.ConfigMaps {
			if g.Nodes["ConfigMap/"+p.Namespace+"/"+c] != nil {
				uses["ConfigMap/"+p.Namespace+"/"+c] = true
			}
		}
		if len(uses) == 0 {
			continue
		}
		kind, name, _ := strings.Cut(p.Workload, "/")
		key := kind + "/" + p.Namespace + "/" + name
		w := g.Nodes[key]
		if w == nil {
			w = &Node{Key: key, Kind: kind, Namespace: p.Namespace, Name: name}
			g.Nodes[key] = w
		}
		w.Pods++
		if p.Ready {
			w.Ready++
		} else if w.Detail == "" || p.Reason != "" {
			w.Detail = p.Reason
		}
		for k := range uses {
			g.edge(k, key)
		}
	}
	for _, n := range g.Nodes {
		if n.Res == nil && n.Pods > 0 {
			n.Status = fmt.Sprintf("%d/%d ready", n.Ready, n.Pods)
			switch {
			case n.Ready == n.Pods:
				n.Health = Healthy
			case n.Ready == 0:
				n.Health = Failing
			default:
				n.Health = Pending
			}
		}
	}
	// A Secret is as healthy as the worst resource writing it.
	for _, n := range g.Nodes {
		if n.Res != nil || n.Pods > 0 {
			continue
		}
		for _, p := range g.parents[n.Key] {
			if pn := g.Nodes[p]; pn.Health > n.Health {
				n.Health = pn.Health
			}
		}
	}
	return g
}

func nodeDetail(r *Resource) string {
	var parts []string
	switch {
	case len(r.Sources) > 0 && !(r.Kind.FamilyName() == FamilyESO && r.Kind.Role != "store" && len(r.Parents) > 0 && strings.HasPrefix(r.Parents[0], "Secret/")):
		var src []string
		for _, s := range r.Sources {
			src = append(src, s.String())
		}
		parts = append(parts, "← "+strings.Join(src, "; "))
	case r.Kind.Role == "connection" || (r.Kind.Role == "store" && r.Address != ""):
		parts = append(parts, r.Address)
	case r.Detail != "":
		parts = append(parts, r.Detail)
	}
	if r.Kind.Role == "auth" && r.Auth != "" {
		parts = append(parts, r.Auth)
	}
	for _, t := range r.Templates {
		n := len(t.Data)
		desc := fmt.Sprintf("template %d key(s)", n)
		if t.Raw != "" && n == 0 {
			desc = "template (YAML)"
		}
		if len(t.Vars) > 0 {
			desc += " from " + strings.Join(t.Vars, ", ")
		}
		parts = append(parts, desc)
	}
	return strings.Join(parts, "  ")
}

// Namespaces lists the namespaces holding graph nodes, with counts.
type NamespaceSummary struct {
	Name      string
	Resources int
	Failing   int
	Pending   int
	Kinds     []string
}

// Namespaces summarizes the namespaces of the resources (no pods needed).
func Namespaces(resources []Resource) []NamespaceSummary {
	by := map[string]*NamespaceSummary{}
	kinds := map[string]map[string]bool{}
	for _, r := range resources {
		ns := r.Namespace
		if ns == "" {
			continue // cluster-scoped: shown in every namespace that uses it
		}
		s := by[ns]
		if s == nil {
			s = &NamespaceSummary{Name: ns}
			by[ns] = s
			kinds[ns] = map[string]bool{}
		}
		s.Resources++
		switch r.Health {
		case Failing:
			s.Failing++
		case Pending:
			s.Pending++
		}
		kinds[ns][familyShort(r.Kind.FamilyName())] = true
	}
	var out []NamespaceSummary
	for _, s := range by {
		for _, f := range Families {
			if kinds[s.Name][familyShort(f)] {
				s.Kinds = append(s.Kinds, familyShort(f))
			}
		}
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func familyShort(f string) string {
	switch f {
	case FamilyESO:
		return "ESO"
	case FamilyCertManager:
		return "cert-manager"
	}
	return "operator"
}

// TreeNode is one line of a namespace tree.
type TreeNode struct {
	Node     *Node
	Children []*TreeNode
	Repeat   bool // already shown above; not expanded again
}

// Tree renders the flows touching a namespace as trees, top down:
// connection → auth → InfisicalStaticSecret → Secret → ExternalSecret
// (template) → Secret → Deployment. Everything in the namespace is
// included, plus what it comes from in other namespaces or at cluster scope.
func (g *Graph) Tree(namespace string) []*TreeNode {
	in := map[string]bool{}
	var up func(k string)
	up = func(k string) {
		if in[k] {
			return
		}
		in[k] = true
		for _, p := range g.parents[k] {
			up(p)
		}
	}
	for k, n := range g.Nodes {
		if n.Namespace == namespace {
			up(k)
		}
	}
	// Downstream, stay in the namespace (a connection's other auths are
	// not part of this namespace's story), plus the direct outputs of the
	// namespace's own resources wherever they are written.
	var roots []string
	for k := range in {
		root := true
		for _, p := range g.parents[k] {
			root = root && !in[p]
		}
		if root {
			roots = append(roots, k)
		}
	}
	g.sortKeys(roots)
	shown := map[string]bool{}
	var walk func(k string) *TreeNode
	walk = func(k string) *TreeNode {
		t := &TreeNode{Node: g.Nodes[k]}
		if shown[k] {
			t.Repeat = true
			return t
		}
		shown[k] = true
		kids := []string{}
		for _, c := range g.children[k] {
			if in[c] || g.Nodes[c].Namespace == namespace || g.Nodes[k].Namespace == namespace {
				kids = append(kids, c)
			}
		}
		g.sortKeys(kids)
		for _, c := range kids {
			t.Children = append(t.Children, walk(c))
		}
		return t
	}
	var out []*TreeNode
	for _, r := range roots {
		out = append(out, walk(r))
	}
	return out
}

// kindOrder puts upstream kinds first.
var kindOrder = map[string]int{"connection": 0, "auth": 1, "store": 2, "issuer": 2}

func (g *Graph) sortKeys(keys []string) {
	rank := func(k string) int {
		n := g.Nodes[k]
		switch {
		case n.Res != nil:
			if r, ok := kindOrder[n.Res.Kind.Role]; ok {
				return r
			}
			return 3
		case n.Kind == "Secret" || n.Kind == "ConfigMap":
			return 4
		}
		return 5 // workloads
	}
	sort.SliceStable(keys, func(i, j int) bool {
		a, b := g.Nodes[keys[i]], g.Nodes[keys[j]]
		if ra, rb := rank(keys[i]), rank(keys[j]); ra != rb {
			return ra < rb
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Ref() < b.Ref()
	})
}
