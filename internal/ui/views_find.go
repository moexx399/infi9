package ui

import (
	"context"
	"crypto/sha256"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
)

// ---- find a key across every secret project and environment ----

type findHit struct {
	project infisical.Project
	env     string
	secret  infisical.Secret
}

func newFindView(a *App, pattern string) *tableView {
	v := newTableView(a, "find", "Find")
	v.t.setScope(pattern)
	v.t.setColumns(column{name: "KEY"}, column{name: "PROJECT"}, column{name: "ENV"}, column{name: "PATH", expand: 1},
		column{name: "VER", right: true}, column{name: "AGE", right: true})
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		re = regexp.MustCompile("(?i)" + regexp.QuoteMeta(pattern))
	}
	hits := map[string]findHit{}
	v.acts = []action{keyAct(tcell.KeyEnter, "enter", "Open", func() {
		r, ok := v.t.selected()
		if !ok {
			return
		}
		h := hits[r.key]
		p := h.project
		a.project = &p
		sv := newSecretsView(a, p, h.env, h.secret.Path)
		sv.selectAfterLoad = h.secret.Key
		a.push(sv)
	})}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		var st infisical.CacheStats
		ctx = a.cacheCtx(ctx, &st)
		ps, err := api.ListProjects(ctx)
		if err != nil {
			return nil, err
		}
		type job struct {
			p   infisical.Project
			env string
		}
		var jobs []job
		for _, p := range ps {
			if !isSecretProject(p) {
				continue
			}
			for _, e := range p.Environments {
				jobs = append(jobs, job{p, e.Slug})
			}
		}
		var (
			mu     sync.Mutex
			found  []findHit
			failed int
			done   int
			wg     sync.WaitGroup
		)
		sem := make(chan struct{}, 4)
		for _, j := range jobs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				secrets, err := api.ListSecretsRecursive(ctx, j.p.ID, j.env, "/")
				mu.Lock()
				defer mu.Unlock()
				done++
				n := done
				a.queue(func() { v.t.setState(fmt.Sprintf("searching %d/%d", n, len(jobs))) })
				if err != nil {
					failed++
					return
				}
				for _, s := range secrets {
					if re.MatchString(s.Key) || re.MatchString(infisical.JoinPath(s.Path, s.Key)) {
						found = append(found, findHit{j.p, j.env, s})
					}
				}
			}()
		}
		wg.Wait()
		return func() {
			sort.Slice(found, func(i, j int) bool {
				a, b := found[i], found[j]
				if a.secret.Key != b.secret.Key {
					return a.secret.Key < b.secret.Key
				}
				if a.project.Name != b.project.Name {
					return a.project.Name < b.project.Name
				}
				return a.env < b.env
			})
			rows := make([]row, 0, len(found))
			for i, h := range found {
				k := strconv.Itoa(i)
				hits[k] = h
				rows = append(rows, row{key: k, cells: []string{
					h.secret.Key, h.project.Name, h.env, h.secret.Path, strconv.Itoa(h.secret.Version), age(h.secret.UpdatedAt),
				}})
			}
			v.t.setRows(rows)
			if failed > 0 {
				a.flash(colWarn, fmt.Sprintf("%d of %d environments could not be searched (no access?)", failed, len(jobs)))
			} else {
				a.flash(colOK, fmt.Sprintf("%d match(es) in %d environments%s", len(found), len(jobs), cacheNote(&st)))
			}
		}, nil
	}
	return v
}

// ---- compare a whole folder across environments ----

type envDiffView struct {
	*tableView
	project  infisical.Project
	path     string
	envs     []string
	present  map[string]map[string]infisical.Secret // key -> env -> secret
	groups   map[string]map[string]string           // key -> env -> group letter
	onlyDiff bool
}

func newEnvDiffView(a *App, p infisical.Project, path string) *envDiffView {
	path = infisical.CleanPath(path)
	v := &envDiffView{tableView: newTableView(a, "diff", "Diff"), project: p, path: path}
	v.t.setScope(p.Name + ":" + path)
	v.acts = []action{
		runeAct('v', "Compare values", v.compareValues),
		runeAct('m', "Only differences", func() { v.onlyDiff = !v.onlyDiff; v.render() }),
		keyAct(tcell.KeyEnter, "enter", "Compare key", func() {
			r, ok := v.t.selected()
			if !ok {
				return
			}
			dir, key := splitKeyPath(r.key)
			a.push(newCompareView(a, v.project, dir, key))
		}),
	}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		proj, err := api.GetProject(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		present := map[string]map[string]infisical.Secret{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		var firstErr error
		for _, e := range proj.Environments {
			wg.Add(1)
			go func() {
				defer wg.Done()
				secrets, err := api.ListSecretsRecursive(ctx, p.ID, e.Slug, path)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					if !infisical.IsNotFound(err) && firstErr == nil {
						firstErr = fmt.Errorf("%s: %w", e.Slug, err)
					}
					return
				}
				for _, s := range secrets {
					k := infisical.JoinPath(s.Path, s.Key)
					if present[k] == nil {
						present[k] = map[string]infisical.Secret{}
					}
					present[k][e.Slug] = s
				}
			}()
		}
		wg.Wait()
		if firstErr != nil {
			return nil, firstErr
		}
		return func() {
			v.project = proj
			v.envs = nil
			for _, e := range proj.Environments {
				v.envs = append(v.envs, e.Slug)
			}
			v.present = present
			v.groups = nil
			v.render()
		}, nil
	}
	return v
}

func splitKeyPath(k string) (dir, key string) {
	i := strings.LastIndex(k, "/")
	return infisical.CleanPath(k[:i]), k[i+1:]
}

func (v *envDiffView) render() {
	cols := []column{{name: "KEY", expand: 1}}
	for _, e := range v.envs {
		cols = append(cols, column{name: strings.ToUpper(e), right: true})
	}
	cols = append(cols, column{name: "STATUS"})
	v.t.setColumns(cols...)
	keys := make([]string, 0, len(v.present))
	for k := range v.present {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]row, 0, len(keys))
	diffs := 0
	for _, k := range keys {
		cells := []string{strings.TrimPrefix(strings.TrimPrefix(k, v.path), "/")}
		var missing []string
		for _, e := range v.envs {
			s, ok := v.present[k][e]
			switch {
			case !ok:
				cells = append(cells, "—")
				missing = append(missing, e)
			case v.groups != nil && v.groups[k] != nil:
				cells = append(cells, v.groups[k][e]+" v"+strconv.Itoa(s.Version))
			default:
				cells = append(cells, "v"+strconv.Itoa(s.Version))
			}
		}
		status, color := "present", tcell.Color(0)
		if v.groups != nil {
			status = "same"
		}
		if v.groups != nil && v.groups[k] != nil {
			seen := map[string]bool{}
			for _, g := range v.groups[k] {
				seen[g] = true
			}
			if len(seen) > 1 {
				status, color = "values differ", colWarn
			}
		}
		if len(missing) > 0 {
			status, color = "missing: "+strings.Join(missing, ","), colErr
		}
		if color != 0 {
			diffs++
		} else if v.onlyDiff {
			continue
		}
		rows = append(rows, row{key: k, color: color, cells: append(cells, status)})
	}
	v.t.setRows(rows)
	if v.groups == nil {
		v.a.flash(colFlashInfo, fmt.Sprintf("%d keys, %d missing somewhere. v compares values (fetched, compared, then discarded)", len(keys), diffs))
	}
}

// compareValues fetches every value once, groups identical ones per key as
// A, B, C... and keeps only the letters.
func (v *envDiffView) compareValues() {
	envs := append([]string(nil), v.envs...)
	groups := map[string]map[string]string{}
	v.a.flash(colFlashInfo, "Comparing values…")
	v.a.load(func(ctx context.Context, api infisical.API) (func(), error) {
		hashes := map[string]map[string][32]byte{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		var firstErr error
		for _, e := range envs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				vals, err := api.ListSecretValues(ctx, v.project.ID, e, v.path)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					if !infisical.IsNotFound(err) && firstErr == nil {
						firstErr = fmt.Errorf("%s: %w", e, err)
					}
					return
				}
				for k, val := range vals {
					if hashes[k] == nil {
						hashes[k] = map[string][32]byte{}
					}
					hashes[k][e] = sha256.Sum256([]byte(val))
				}
			}()
		}
		wg.Wait()
		if firstErr != nil {
			return nil, firstErr
		}
		for k, byEnv := range hashes {
			letters := map[[32]byte]string{}
			groups[k] = map[string]string{}
			for _, e := range envs {
				h, ok := byEnv[e]
				if !ok {
					continue
				}
				l, ok := letters[h]
				if !ok {
					l = string(rune('A' + len(letters)))
					letters[h] = l
				}
				groups[k][e] = l
			}
		}
		return func() {
			v.groups = groups
			v.render()
			n := 0
			for _, g := range groups {
				seen := map[string]bool{}
				for _, l := range g {
					seen[l] = true
				}
				if len(seen) > 1 {
					n++
				}
			}
			v.a.flash(colOK, fmt.Sprintf("%d key(s) have different values across environments", n))
		}, nil
	}, nil)
}
