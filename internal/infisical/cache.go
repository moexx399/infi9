package infisical

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Cached wraps an API with a metadata cache for the slow fan-out calls:
// the project list and recursive secret listings (key names and paths, never
// values). Callers opt in per request with UseCache; everything else passes
// straight through. With Dir set, entries also persist on disk (0600) so the
// next start is instant.
type Cached struct {
	API
	Dir string        // "" keeps the cache in memory only
	TTL time.Duration // entries older than this are refetched
	Key string        // identifies the server and identity (see CacheKey)

	mu  sync.Mutex
	mem map[string]cacheEntry
}

type cacheEntry struct {
	At   time.Time       `json:"at"`
	Data json.RawMessage `json:"data"`
}

type cacheCtxKey int

const (
	ctxUseCache cacheCtxKey = iota
	ctxCacheStats
)

// CacheStats collects cache hits for one request tree.
type CacheStats struct {
	mu     sync.Mutex
	Hits   int
	Misses int
	Oldest time.Time
}

func (s *CacheStats) hit(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Hits++
	if s.Oldest.IsZero() || at.Before(s.Oldest) {
		s.Oldest = at
	}
}

func (s *CacheStats) miss() {
	s.mu.Lock()
	s.Misses++
	s.mu.Unlock()
}

// UseCache marks ctx as allowed to use cached results, recording hits in
// stats (which may be nil).
func UseCache(ctx context.Context, stats *CacheStats) context.Context {
	ctx = context.WithValue(ctx, ctxUseCache, true)
	if stats != nil {
		ctx = context.WithValue(ctx, ctxCacheStats, stats)
	}
	return ctx
}

func usesCache(ctx context.Context) (bool, *CacheStats) {
	ok, _ := ctx.Value(ctxUseCache).(bool)
	st, _ := ctx.Value(ctxCacheStats).(*CacheStats)
	return ok, st
}

// CacheKey derives a file-safe key from the server and the identity.
func CacheKey(host, identity string) string {
	sum := sha256.Sum256([]byte(host + "\x00" + identity))
	return hex.EncodeToString(sum[:8])
}

// Unwrap returns the wrapped API (for optional interfaces like Writer).
func (c *Cached) Unwrap() API { return c.API }

// AsWriter finds the Writer behind any wrappers.
func AsWriter(api API) (Writer, bool) {
	for api != nil {
		if w, ok := api.(Writer); ok {
			return w, true
		}
		u, ok := api.(interface{ Unwrap() API })
		if !ok {
			return nil, false
		}
		api = u.Unwrap()
	}
	return nil, false
}

func (c *Cached) file() string {
	return filepath.Join(c.Dir, "meta-"+c.Key+".json")
}

// loadDisk fills the memory cache from disk once.
func (c *Cached) loadDisk() {
	if c.mem != nil {
		return
	}
	c.mem = map[string]cacheEntry{}
	if c.Dir == "" {
		return
	}
	b, err := os.ReadFile(c.file())
	if err != nil {
		return
	}
	_ = json.Unmarshal(b, &c.mem)
}

func (c *Cached) saveDisk() {
	if c.Dir == "" {
		return
	}
	// Drop expired entries so the file doesn't grow forever.
	keep := map[string]cacheEntry{}
	for k, e := range c.mem {
		if time.Since(e.At) < max(c.TTL*4, 24*time.Hour) {
			keep[k] = e
		}
	}
	b, err := json.Marshal(keep)
	if err != nil {
		return
	}
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return
	}
	tmp, err := os.CreateTemp(c.Dir, "meta-*.tmp")
	if err != nil {
		return
	}
	_, werr := tmp.Write(b)
	cerr := tmp.Close()
	if werr != nil || cerr != nil || os.Chmod(tmp.Name(), 0o600) != nil || os.Rename(tmp.Name(), c.file()) != nil {
		os.Remove(tmp.Name())
	}
}

func cached[T any](c *Cached, ctx context.Context, key string, fetch func() (T, error)) (T, error) {
	use, stats := usesCache(ctx)
	if use {
		c.mu.Lock()
		c.loadDisk()
		e, ok := c.mem[key]
		c.mu.Unlock()
		if ok && time.Since(e.At) < c.TTL {
			var v T
			if json.Unmarshal(e.Data, &v) == nil {
				if stats != nil {
					stats.hit(e.At)
				}
				return v, nil
			}
		}
		if stats != nil {
			stats.miss()
		}
	}
	v, err := fetch()
	if err != nil {
		return v, err
	}
	// Always store fresh results, so a forced reload refreshes the cache.
	if b, err := json.Marshal(v); err == nil {
		c.mu.Lock()
		c.loadDisk()
		c.mem[key] = cacheEntry{At: time.Now(), Data: b}
		c.saveDisk()
		c.mu.Unlock()
	}
	return v, nil
}

// ListProjects implements API.
func (c *Cached) ListProjects(ctx context.Context) ([]Project, error) {
	return cached(c, ctx, "projects", func() ([]Project, error) { return c.API.ListProjects(ctx) })
}

// ListSecretsRecursive implements API. Results never contain values.
func (c *Cached) ListSecretsRecursive(ctx context.Context, projectID, env, path string) ([]Secret, error) {
	return cached(c, ctx, "rsec|"+projectID+"|"+env+"|"+path, func() ([]Secret, error) {
		ss, err := c.API.ListSecretsRecursive(ctx, projectID, env, path)
		for i := range ss {
			ss[i].Value = "" // belt and braces: never persist a value
		}
		return ss, err
	})
}

// Clear drops every cached entry (memory and disk).
func (c *Cached) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mem = map[string]cacheEntry{}
	if c.Dir != "" {
		os.Remove(c.file())
	}
}
