package infisical

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCachedOptInAndPersistence(t *testing.T) {
	f := NewDemo()
	dir := t.TempDir()
	c := &Cached{API: f, Dir: dir, TTL: time.Minute, Key: CacheKey("h", "id")}
	ctx := context.Background()

	// Without UseCache every call goes through.
	_, _ = c.ListProjects(ctx)
	_, _ = c.ListProjects(ctx)
	if f.CallCount("ListProjects") != 2 {
		t.Fatalf("uncached calls = %d", f.CallCount("ListProjects"))
	}
	var st CacheStats
	cctx := UseCache(ctx, &st)
	ps, err := c.ListProjects(cctx)
	if err != nil || len(ps) == 0 || f.CallCount("ListProjects") != 2 || st.Hits != 1 {
		t.Fatalf("cached: %d projects, %v, calls %d, hits %d", len(ps), err, f.CallCount("ListProjects"), st.Hits)
	}
	pid := ps[0].ID
	if _, err := c.ListSecretsRecursive(cctx, pid, "dev", "/"); err != nil {
		t.Fatal(err)
	}
	// A new process (fresh wrapper) reads the disk cache.
	c2 := &Cached{API: f, Dir: dir, TTL: time.Minute, Key: CacheKey("h", "id")}
	before := f.CallCount("ListSecretsRecursive")
	ss, err := c2.ListSecretsRecursive(UseCache(ctx, nil), pid, "dev", "/")
	if err != nil || len(ss) == 0 || f.CallCount("ListSecretsRecursive") != before {
		t.Fatalf("disk cache miss: %d secrets, %v", len(ss), err)
	}
	// Different identity: separate cache.
	c3 := &Cached{API: f, Dir: dir, TTL: time.Minute, Key: CacheKey("h", "other")}
	_, _ = c3.ListProjects(UseCache(ctx, nil))
	if f.CallCount("ListProjects") != 3 {
		t.Fatal("cache shared across identities")
	}
	// Expired entries are refetched.
	c2.TTL = 0
	_, _ = c2.ListSecretsRecursive(UseCache(ctx, nil), pid, "dev", "/")
	if f.CallCount("ListSecretsRecursive") != before+1 {
		t.Fatal("expired entry served")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "meta-"+CacheKey("h", "id")+".json"))
	var raw map[string]cacheEntry
	if err := json.Unmarshal(b, &raw); err != nil || len(raw) < 2 {
		t.Fatalf("disk file: %v, %d entries", err, len(raw))
	}
	c.Clear()
	if _, err := os.Stat(filepath.Join(dir, "meta-"+CacheKey("h", "id")+".json")); !os.IsNotExist(err) {
		t.Fatal("Clear left the file")
	}
	if _, ok := AsWriter(c); !ok {
		t.Fatal("Writer hidden by the cache wrapper")
	}
}

func TestCachedNeverStoresValues(t *testing.T) {
	srv := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A misbehaving server that returns values despite viewSecretValue=false.
		writeJSON(w, 200, map[string]any{"secrets": []map[string]any{{"id": "1", "secretKey": "K", "secretValue": "hunter2", "type": "shared"}}})
	}), nil)
	dir := t.TempDir()
	c := &Cached{API: srv, Dir: dir, TTL: time.Minute, Key: "k"}
	ss, err := c.ListSecretsRecursive(UseCache(context.Background(), nil), "p", "dev", "/")
	if err != nil || ss[0].Value != "" {
		t.Fatalf("value returned: %+v %v", ss, err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "meta-k.json"))
	if strings.Contains(string(b), "hunter2") {
		t.Fatal("value persisted")
	}
}
