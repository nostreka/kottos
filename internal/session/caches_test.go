package session

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/nostreka/kottos/internal/sandbox"
)

const testCacheBytes = 1 << 20

// roomy limits never remove anything.
var roomy = sandbox.CacheLimits{MaxBytes: 1 << 40, MaxAgeSeconds: 3600}

func openCache(t *testing.T, mgr *Manager, project, toolchain string) *OpenedCache {
	t.Helper()
	c, err := mgr.OpenCache(context.Background(), CacheKey{Project: project, Toolchain: toolchain})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newTestManager(t *testing.T) *Manager {
	t.Helper()
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.CloseStore() })
	return mgr
}

// fillCache adds a file to the cache of a project and ends its use.
func fillCache(t *testing.T, mgr *Manager, project string) string {
	t.Helper()
	c := openCache(t, mgr, project, "tools")
	defer c.Close()
	// Go makes the directories of modules read-only.
	dir := filepath.Join(c.Dir, "module")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data"), make([]byte, testCacheBytes), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	return c.Dir
}

func gcCaches(t *testing.T, mgr *Manager, limits sandbox.CacheLimits) (removed, kept []string) {
	t.Helper()
	res, err := mgr.GCCaches(context.Background(), limits)
	if err != nil {
		t.Fatal(err)
	}
	var bytes int64
	for _, c := range res.Removed {
		removed = append(removed, c.Project)
		if _, err := os.Stat(c.Path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the files of %s are left: %v", c.Project, err)
		}
	}
	for _, c := range res.Kept {
		kept = append(kept, c.Project)
		bytes += c.Bytes
		if _, err := os.Stat(c.Path); err != nil {
			t.Errorf("the files of %s are gone: %v", c.Project, err)
		}
	}
	if res.StoreBytes != bytes || res.OverBudget != (bytes > limits.MaxBytes) {
		t.Errorf("unexpected totals %+v", res)
	}
	return removed, kept
}

func TestCacheBelongsToOwnerProjectAndToolchain(t *testing.T) {
	mgr := newTestManager(t)
	dirs := map[string]bool{}
	for _, key := range []CacheKey{
		{"ada", "example.com/a", "go1"}, {"ada", "example.com/a", "go2"}, {"ada", "example.com/b", "go1"}, {"bob", "example.com/a", "go1"},
	} {
		for _, reused := range []bool{false, true} {
			c, err := mgr.OpenCache(context.Background(), key)
			if err != nil || c.Reused != reused {
				t.Fatalf("%+v: %+v, %v", key, c, err)
			}
			dirs[c.Dir] = true
			c.Close()
		}
	}
	if len(dirs) != 4 {
		t.Errorf("expected 4 directories, got %v", dirs)
	}
}

func TestCacheGCKeepsLimitsAndCachesInUse(t *testing.T) {
	mgr := newTestManager(t)
	for _, project := range []string{"old", "busy", "new"} {
		fillCache(t, mgr, project)
	}
	if removed, kept := gcCaches(t, mgr, roomy); removed != nil || !slices.Equal(kept, []string{"old", "busy", "new"}) {
		t.Fatalf("removed %v, kept %v", removed, kept)
	}

	// Another use makes a cache the newest, and nobody removes one in use.
	fillAgain := openCache(t, mgr, "old", "tools")
	fillAgain.Close()
	busy := openCache(t, mgr, "busy", "tools")
	limits := roomy
	limits.MaxBytes = 2*testCacheBytes + testCacheBytes/2
	if removed, kept := gcCaches(t, mgr, limits); !slices.Equal(removed, []string{"new"}) || !slices.Equal(kept, []string{"old", "busy"}) {
		t.Errorf("by size: removed %v, kept %v", removed, kept)
	}
	limits = sandbox.CacheLimits{MaxBytes: 1, MaxAgeSeconds: 0}
	if removed, kept := gcCaches(t, mgr, limits); !slices.Equal(removed, []string{"old"}) || !slices.Equal(kept, []string{"busy"}) {
		t.Errorf("in use: removed %v, kept %v", removed, kept)
	}

	// What the run wrote meanwhile counts afterwards.
	if err := os.WriteFile(filepath.Join(busy.Dir, "more"), make([]byte, 2*testCacheBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	busy.Close()
	limits = roomy
	limits.MaxBytes = 2 * testCacheBytes
	if removed, _ := gcCaches(t, mgr, limits); !slices.Equal(removed, []string{"busy"}) {
		t.Errorf("grown: removed %v", removed)
	}

	fillCache(t, mgr, "unused")
	if _, err := mgr.store.db.Exec("UPDATE caches SET used_at = ?", time.Now().Add(-2*time.Hour).UnixNano()); err != nil {
		t.Fatal(err)
	}
	if removed, _ := gcCaches(t, mgr, roomy); !slices.Equal(removed, []string{"unused"}) {
		t.Errorf("by age: removed %v", removed)
	}
}

func TestCachesGiveWayOnAFullDisk(t *testing.T) {
	mgr := newTestManager(t)
	fillCache(t, mgr, "unused")
	busy := openCache(t, mgr, "busy", "tools")
	defer busy.Close()
	// No disk is completely free.
	limits := roomy
	limits.MinFreePercent = 100
	if removed, kept := gcCaches(t, mgr, limits); !slices.Equal(removed, []string{"unused"}) || !slices.Equal(kept, []string{"busy"}) {
		t.Errorf("removed %v, kept %v", removed, kept)
	}
	if err := mgr.RequireFreeSpace(100); !errors.Is(err, ErrDiskFull) {
		t.Errorf("expected a full disk, got %v", err)
	}
	if err := mgr.RequireFreeSpace(0); err != nil {
		t.Error(err)
	}
}

// A run that ends while a cleanup measures its cache may have written more.
func TestCacheGrowsDuringGC(t *testing.T) {
	ctx := context.Background()
	mgr := newTestManager(t)
	busy := openCache(t, mgr, "busy", "tools")
	early, err := mgr.measureCaches(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(busy.Dir, "data"), make([]byte, testCacheBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	busy.Close()
	if _, err := mgr.removeCaches(ctx, early, roomy); err != nil {
		t.Fatal(err)
	}
	size := func() int64 {
		t.Helper()
		res, err := mgr.GCCaches(ctx, roomy)
		if err != nil {
			t.Fatal(err)
		}
		return res.StoreBytes
	}
	if got := size(); got < testCacheBytes {
		t.Errorf("the cleanup after the run sees %d bytes", got)
	}
	// The early measurement arrives after the final one.
	if _, err := mgr.removeCaches(ctx, early, roomy); err != nil {
		t.Fatal(err)
	}
	if got := size(); got < testCacheBytes {
		t.Errorf("an older measurement leaves %d bytes", got)
	}
}

// Uses and cleanups at the same time never take a cache away from its user.
func TestCacheGCDuringUse(t *testing.T) {
	mgr := newTestManager(t)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			other, err := NewManager(mgr.StateDir)
			if err != nil {
				t.Error(err)
				return
			}
			defer other.CloseStore()
			for range 15 {
				c, err := other.OpenCache(context.Background(), CacheKey{Project: "shared", Toolchain: "tools"})
				if err != nil {
					t.Error(err)
					return
				}
				file, err := os.CreateTemp(c.Dir, "")
				if err == nil {
					_, err = file.Write(make([]byte, 4096))
					_ = file.Close()
				}
				if err == nil {
					_, err = os.Stat(file.Name())
				}
				if err != nil {
					t.Errorf("the cache in use has changed: %v", err)
				}
				c.Close()
				if _, err := other.GCCaches(context.Background(), sandbox.CacheLimits{}); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	gcCaches(t, mgr, sandbox.CacheLimits{})
	if left, _ := os.ReadDir(mgr.store.cachesDir); len(left) > 0 {
		t.Errorf("left: %v", left)
	}
}
