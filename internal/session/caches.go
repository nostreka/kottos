package session

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/nostreka/kottos/internal/sandbox"
)

const cacheDirPrefix = "cch_"

// ErrDiskFull means that the disk has less free space than runs have to leave.
var ErrDiskFull = errors.New("not enough free disk space")

const cachesSchemaSQL = `
CREATE TABLE IF NOT EXISTS caches (
	id         TEXT PRIMARY KEY,
	dir        TEXT NOT NULL UNIQUE,
	owner      TEXT NOT NULL,
	project    TEXT NOT NULL,
	toolchain  TEXT NOT NULL,
	bytes      INTEGER NOT NULL DEFAULT 0,
	measured   INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	used_at    INTEGER NOT NULL
);
`

// CacheKey says who shares a cache.
type CacheKey struct {
	Owner   string `json:"owner"`
	Project string `json:"project"`
	// Toolchain identifies the tools of the machine that fill the cache.
	Toolchain string `json:"toolchain"`
}

func (k CacheKey) id() string {
	sum := sha256.Sum256([]byte(k.Owner + "\x00" + k.Project + "\x00" + k.Toolchain))
	return hex.EncodeToString(sum[:])
}

// Cache holds what the runs of one project downloaded and compiled.
type Cache struct {
	CacheKey
	// Bytes is the allocated disk space after the last run.
	Bytes     int64     `json:"bytes"`
	CreatedAt time.Time `json:"created_at"`
	UsedAt    time.Time `json:"used_at"`
	// InUse means that a run is using the cache now.
	InUse bool `json:"in_use"`
	// Path is where the files are.
	Path string `json:"path"`

	id       string
	measured bool
}

// CacheGCResult reports a cleanup of the caches.
type CacheGCResult struct {
	Removed    []Cache `json:"removed"`
	Kept       []Cache `json:"kept"`
	StoreBytes int64   `json:"store_bytes"`
	// OverBudget means that caches in use exceed the limit.
	OverBudget bool `json:"over_budget"`
}

// OpenedCache protects a cache from cleanups until it is closed.
type OpenedCache struct {
	Key CacheKey
	Dir string
	// Reused means that an earlier run has used the cache.
	Reused bool
	lock   *os.File
}

// Lock protects the cache. A process that inherits it can take over the use with
// AdoptCache.
func (c *OpenedCache) Lock() *os.File { return c.lock }

// AdoptCache takes over the use of a cache from the process that has opened it.
func AdoptCache(dir string, lock *os.File) *OpenedCache {
	return &OpenedCache{Dir: dir, lock: lock}
}

// Close ends the use of the cache. GCCaches measures it afterwards.
func (c *OpenedCache) Close() { _ = c.lock.Close() }

// OpenCache returns the cache for key and creates it when there is none. Runs
// can share it, because the tools that fill it expect others to do the same.
func (m *Manager) OpenCache(ctx context.Context, key CacheKey) (*OpenedCache, error) {
	owner, err := resolveOwner(key.Owner)
	if err != nil {
		return nil, err
	}
	key.Owner = owner
	newDir, err := NewID("cch", 8)
	if err != nil {
		return nil, err
	}
	cache := &OpenedCache{Key: key}
	err = m.store.immediate(ctx, func(conn *sql.Conn) error {
		if cache.lock != nil { // from an attempt that could not be committed
			cache.Close()
			cache.lock = nil
		}
		now := time.Now().UnixNano()
		if _, err := conn.ExecContext(ctx, `INSERT INTO caches (id, dir, owner, project, toolchain, created_at, used_at) VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET used_at = excluded.used_at, measured = 0`,
			key.id(), newDir, key.Owner, key.Project, key.Toolchain, now, now); err != nil {
			return err
		}
		var dir string
		if err := conn.QueryRowContext(ctx, "SELECT dir FROM caches WHERE id = ?", key.id()).Scan(&dir); err != nil {
			return err
		}
		cache.Reused = dir != newDir
		cache.Dir = filepath.Join(m.store.cachesDir, dir)
		if err := os.MkdirAll(cache.Dir, 0o700); err != nil {
			return err
		}
		cache.lock, err = lockDir(cache.Dir, syscall.LOCK_SH)
		return err
	})
	if err != nil {
		if cache.lock != nil {
			cache.Close()
		}
		return nil, fmt.Errorf("open cache: %w", err)
	}
	return cache, nil
}

// Caches lists the caches, the least recently used first.
func (m *Manager) Caches(ctx context.Context) ([]Cache, error) {
	var caches []Cache
	err := m.store.immediate(ctx, func(conn *sql.Conn) (err error) {
		caches, err = m.store.listCaches(ctx, conn)
		return err
	})
	return caches, err
}

// GCCaches measures the caches that runs have used since the last time. Then it
// removes those that nobody has used for too long, and the least recently used
// ones until the rest keeps to the limits. Caches in use stay, also when MaxBytes
// is 0 and nothing else does.
func (m *Manager) GCCaches(ctx context.Context, limits sandbox.CacheLimits) (*CacheGCResult, error) {
	measured, err := m.measureCaches(ctx)
	if err != nil {
		return nil, fmt.Errorf("measure caches: %w", err)
	}
	return m.removeCaches(ctx, measured, limits)
}

// measureCaches returns the caches by ID that need a new size. This can take a
// while, so it does not hold up runs that start or end meanwhile.
func (m *Manager) measureCaches(ctx context.Context) (map[string]Cache, error) {
	caches, err := m.Caches(ctx)
	if err != nil {
		return nil, err
	}
	measured := map[string]Cache{}
	for _, c := range caches {
		if c.measured {
			continue
		}
		if c.Bytes, err = allocatedBytes(c.Path); err != nil {
			return nil, err
		}
		measured[c.id] = c
	}
	return measured, nil
}

func (m *Manager) removeCaches(ctx context.Context, measured map[string]Cache, limits sandbox.CacheLimits) (*CacheGCResult, error) {
	free, reserve, err := diskSpace(m.store.cachesDir, limits.MinFreePercent)
	if err != nil {
		return nil, err
	}
	res := &CacheGCResult{}
	err = m.store.immediate(ctx, func(conn *sql.Conn) error {
		res.Removed, res.Kept, res.StoreBytes = []Cache{}, []Cache{}, 0
		caches, err := m.store.listCaches(ctx, conn)
		if err != nil {
			return err
		}
		for i := range caches {
			c := &caches[i]
			// Another cleanup may have finished a newer measurement.
			if then, ok := measured[c.id]; ok && !c.measured && c.Path == then.Path {
				c.Bytes = then.Bytes
				// A run that was there at any time since may have written more.
				final := !then.InUse && !c.InUse && c.UsedAt.Equal(then.UsedAt)
				if _, err := conn.ExecContext(ctx, "UPDATE caches SET bytes = ?, measured = ? WHERE id = ?", c.Bytes, final, c.id); err != nil {
					return err
				}
			}
			res.StoreBytes += c.Bytes
		}
		missing := reserve - free
		for _, c := range caches {
			expired := time.Since(c.UsedAt) > limits.MaxAge()
			fits := limits.MaxBytes > 0 && res.StoreBytes <= limits.MaxBytes
			if c.InUse || !expired && fits && missing <= 0 {
				res.Kept = append(res.Kept, c)
				continue
			}
			if _, err := conn.ExecContext(ctx, "DELETE FROM caches WHERE id = ?", c.id); err != nil {
				return err
			}
			res.StoreBytes -= c.Bytes
			missing -= c.Bytes
			res.Removed = append(res.Removed, c)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("select caches: %w", err)
	}
	res.OverBudget = res.StoreBytes > limits.MaxBytes

	// Also what an interrupted cleanup has left.
	_, err = m.removeUnusedDirs(ctx, m.store.cachesDir, cacheDirPrefix, func(ctx context.Context, conn *sql.Conn) ([]string, error) {
		caches, err := m.store.listCaches(ctx, conn)
		recorded := make([]string, len(caches))
		for i, c := range caches {
			recorded[i] = c.Path
		}
		return recorded, err
	})
	if err != nil {
		return nil, fmt.Errorf("remove caches: %w", err)
	}
	return res, nil
}

// RequireFreeSpace fails when less than percent of the disk is free.
func (m *Manager) RequireFreeSpace(percent int) error {
	free, reserve, err := diskSpace(m.StateDir, percent)
	if err != nil {
		return err
	}
	if free < reserve {
		return fmt.Errorf("%w: %s has %d MiB left, and runs leave at least %d MiB (%d%%) free",
			ErrDiskFull, m.StateDir, free>>20, reserve>>20, percent)
	}
	return nil
}

// diskSpace returns the free space of the file system that holds path and how
// much percent of the whole is.
func diskSpace(path string, percent int) (free, reserve int64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, fmt.Errorf("measure free space: %w", err)
	}
	size := int64(st.Bsize)
	return int64(st.Bavail) * size, int64(st.Blocks) / 100 * int64(percent) * size, nil
}

// listCaches runs in a transaction, so no run can start or end using a cache
// through this store at the same time.
func (s *store) listCaches(ctx context.Context, conn *sql.Conn) ([]Cache, error) {
	rows, err := conn.QueryContext(ctx, "SELECT id, dir, owner, project, toolchain, bytes, measured, created_at, used_at FROM caches ORDER BY used_at")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	caches := []Cache{}
	for rows.Next() {
		var c Cache
		var dir string
		var created, used int64
		if err := rows.Scan(&c.id, &dir, &c.Owner, &c.Project, &c.Toolchain, &c.Bytes, &c.measured, &created, &used); err != nil {
			return nil, err
		}
		c.CreatedAt, c.UsedAt = time.Unix(0, created).UTC(), time.Unix(0, used).UTC()
		c.Path = filepath.Join(s.cachesDir, dir)
		lock, err := LockDir(c.Path)
		if err == nil {
			_ = lock.Close()
		} else if c.InUse = errors.Is(err, syscall.EWOULDBLOCK); !c.InUse && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		caches = append(caches, c)
	}
	return caches, rows.Err()
}
