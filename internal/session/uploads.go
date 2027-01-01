package session

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
)

const uploadDirPrefix = "upl_"

// Upload is a directory in the store for files that came from another machine.
type Upload struct {
	Dir  string
	mgr  *Manager
	lock *os.File
}

// NewUpload creates an empty directory. Call Release when the command that
// needs the files is done.
func (m *Manager) NewUpload(ctx context.Context) (*Upload, error) {
	dir, lock, err := m.newLockedDir(ctx, m.store.uploadsDir, strings.TrimSuffix(uploadDirPrefix, "_"))
	if err != nil {
		return nil, err
	}
	return &Upload{Dir: filepath.Join(m.store.uploadsDir, dir), mgr: m, lock: lock}, nil
}

// Lock is the lock that keeps the directory. A process that inherits it can take
// over the upload with AdoptUpload.
func (u *Upload) Lock() *os.File { return u.lock }

// AdoptUpload takes over an upload from the process that has received it.
func (m *Manager) AdoptUpload(dir string, lock *os.File) *Upload {
	return &Upload{Dir: dir, mgr: m, lock: lock}
}

// Release removes the files, unless they are the overlay of an active session.
// Those go when the session ends.
func (u *Upload) Release() {
	_ = u.lock.Close()
	u.mgr.removeUnusedUploads()
}

// removeUnusedUploads deletes uploads that no command and no active session
// uses, including those of killed commands.
func (m *Manager) removeUnusedUploads() {
	if entries, err := os.ReadDir(m.store.uploadsDir); err != nil || len(entries) == 0 {
		return
	}
	// What cannot be removed now is found again by the next call.
	_, _ = m.removeUnusedDirs(context.Background(), m.store.uploadsDir, uploadDirPrefix, func(ctx context.Context, conn *sql.Conn) ([]string, error) {
		rows, err := conn.QueryContext(ctx, "SELECT overlay FROM sessions WHERE overlay != '' AND state IN ('starting', 'running')")
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var used []string
		for rows.Next() {
			var overlay string
			if err := rows.Scan(&overlay); err != nil {
				return nil, err
			}
			if dir, _, ok := m.store.splitUpload(overlay); ok {
				used = append(used, dir)
			}
		}
		return used, rows.Err()
	})
}

// splitUpload splits a path into its upload directory and the rest.
func (s *store) splitUpload(path string) (dir, rest string, ok bool) {
	rel, ok := strings.CutPrefix(path, s.uploadsDir+string(filepath.Separator))
	if !ok {
		return "", "", false
	}
	name, rest, _ := strings.Cut(rel, string(filepath.Separator))
	return filepath.Join(s.uploadsDir, name), rest, true
}

// sameOverlay compares overlays of a repeated request, which uploads its files
// again. The rest of the path identifies where they came from.
func (s *store) sameOverlay(a, b string) bool {
	_, restA, okA := s.splitUpload(a)
	_, restB, okB := s.splitUpload(b)
	return a == b || okA && okB && restA == restB
}
