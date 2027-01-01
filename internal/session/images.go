package session

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/nostreka/kottos/internal/profile"
	"golang.org/x/sys/unix"
)

// Channels of an image name. Promotion moves both together.
const (
	ChannelLatest   = "latest"
	ChannelPrevious = "previous"
)

const imageIDPrefix = "sha256:"

var (
	ErrImageNotFound  = errors.New("image not found")
	ErrInvalidImage   = errors.New("invalid image")
	ErrChannelChanged = errors.New("latest has changed")
)

const imagesSchemaSQL = `
CREATE TABLE IF NOT EXISTS images (
	id         TEXT PRIMARY KEY,
	name       TEXT NOT NULL,
	dir        TEXT NOT NULL UNIQUE,
	bytes      INTEGER NOT NULL,
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS image_channels (
	name     TEXT NOT NULL,
	channel  TEXT NOT NULL,
	image_id TEXT NOT NULL,
	PRIMARY KEY (name, channel)
);
`

// Image is an immutable copy of a profile directory in the store.
type Image struct {
	// ID is the digest of the content, including file names and modes.
	ID   string `json:"id"`
	Name string `json:"name"`
	// Bytes is the disk space allocated to the files. Copies on a file system
	// with shared extents can occupy less.
	Bytes     int64     `json:"bytes"`
	CreatedAt time.Time `json:"created_at"`
	Channels  []string  `json:"channels"`
	// Sessions lists the active sessions that run on the image.
	Sessions []string `json:"sessions"`
	// Path is where the files are, for reading only.
	Path string `json:"path"`
}

func (i Image) protected() bool {
	return len(i.Channels) > 0 || len(i.Sessions) > 0
}

// ImageGCResult reports a cleanup of the store.
type ImageGCResult struct {
	Removed []Image `json:"removed"`
	Kept    []Image `json:"kept"`
	// Leftovers counts directories of interrupted additions or cleanups.
	Leftovers  int   `json:"leftovers"`
	StoreBytes int64 `json:"store_bytes"`
	OverBudget bool  `json:"over_budget"`
	// FreedBytes is the measured change of free space on the file system.
	FreedBytes      int64 `json:"freed_bytes"`
	FreeBytesBefore int64 `json:"free_bytes_before"`
	FreeBytesAfter  int64 `json:"free_bytes_after"`
}

// AddImage copies the profile directory src into the store. Content that is
// already there is not stored twice, and reused is true.
func (m *Manager) AddImage(ctx context.Context, src string) (img *Image, reused bool, err error) {
	src, err = filepath.Abs(src)
	if err == nil {
		src, err = filepath.EvalSymlinks(src)
	}
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrInvalidImage, err)
	}
	if withinDir(m.StateDir, src) {
		return nil, false, fmt.Errorf("%w: %s contains the state directory", ErrInvalidImage, src)
	}
	if _, err := profile.LoadFile(filepath.Join(src, profile.DefaultFilename)); err != nil {
		return nil, false, err
	}

	dir, lock, err := m.newLockedDir(ctx, m.store.imagesDir, "img")
	if err != nil {
		return nil, false, err
	}
	// The lock tells a concurrent cleanup that the directory is not a leftover.
	defer lock.Close()
	path := filepath.Join(m.store.imagesDir, dir)
	stored := false
	defer func() {
		if !stored {
			_ = RemoveDirForce(path)
		}
	}()

	digest, err := copyTree(ctx, src, path)
	if err != nil {
		return nil, false, err
	}
	// The source may have changed since the check above.
	p, err := profile.LoadFile(filepath.Join(path, profile.DefaultFilename))
	if err != nil {
		return nil, false, err
	}
	// The record must not survive a power loss that its files did not.
	if err := syncFilesystem(path); err != nil {
		return nil, false, fmt.Errorf("sync image: %w", err)
	}
	bytes, err := allocatedBytes(path)
	if err != nil {
		return nil, false, fmt.Errorf("measure image: %w", err)
	}

	id := imageIDPrefix + digest
	err = m.store.immediate(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx,
			"INSERT INTO images (id, name, dir, bytes, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING",
			id, p.Name, dir, bytes, time.Now().UTC().Format(time.RFC3339Nano))
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		reused = n == 0
		img, err = m.store.findImage(ctx, conn, p.Name, id)
		return err
	})
	if err != nil {
		return nil, false, fmt.Errorf("record image: %w", err)
	}
	stored = !reused
	return img, reused, nil
}

// newLockedDir creates and locks an empty directory in parent. Both happen under
// the write lock of the database, so a cleanup never sees the directory unlocked.
func (m *Manager) newLockedDir(ctx context.Context, parent, prefix string) (string, *os.File, error) {
	dir, err := NewID(prefix, 8)
	if err != nil {
		return "", nil, err
	}
	path := filepath.Join(parent, dir)
	var lock *os.File
	err = m.store.immediate(ctx, func(*sql.Conn) error {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return err
		}
		if lock == nil {
			lock, err = LockDir(path)
		}
		return err
	})
	if err != nil {
		if lock != nil {
			_ = lock.Close()
		}
		_ = os.Remove(path)
		return "", nil, fmt.Errorf("create directory in store: %w", err)
	}
	return dir, lock, nil
}

// PromoteImage makes an image the latest of its name and the former latest the
// previous one. When ifLatest is set, latest must still be that image, or
// "none" when there was no latest yet.
func (m *Manager) PromoteImage(ctx context.Context, ref, ifLatest string) (*Image, error) {
	name, id, _ := strings.Cut(ref, "@")
	var img *Image
	err := m.store.immediate(ctx, func(conn *sql.Conn) error {
		var err error
		if img, err = m.store.findImage(ctx, conn, name, id); err != nil {
			return err
		}
		if slices.Contains(img.Channels, ChannelLatest) {
			return nil
		}
		current := "none"
		err = conn.QueryRowContext(ctx, "SELECT image_id FROM image_channels WHERE name = ? AND channel = ?", name, ChannelLatest).Scan(&current)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if ifLatest != "" && ifLatest != current {
			return fmt.Errorf("%w: %s@%s is %s, expected %s", ErrChannelChanged, name, ChannelLatest, current, ifLatest)
		}
		const set = "INSERT INTO image_channels (name, channel, image_id) VALUES (?, ?, ?) ON CONFLICT(name, channel) DO UPDATE SET image_id = excluded.image_id"
		if current != "none" {
			if _, err := conn.ExecContext(ctx, set, name, ChannelPrevious, current); err != nil {
				return err
			}
		}
		if _, err := conn.ExecContext(ctx, set, name, ChannelLatest, id); err != nil {
			return err
		}
		img, err = m.store.findImage(ctx, conn, name, id)
		return err
	})
	return img, err
}

// Images lists stored images from oldest to newest, all or those of one name.
func (m *Manager) Images(ctx context.Context, name string) ([]Image, error) {
	if err := m.reconcileAll(); err != nil {
		return nil, err
	}
	images := []Image{}
	err := m.store.immediate(ctx, func(conn *sql.Conn) error {
		all, err := m.store.listImages(ctx, conn)
		images = slices.DeleteFunc(all, func(i Image) bool { return name != "" && i.Name != name })
		return err
	})
	return images, err
}

// ResolveImage finds the image that name@latest, name@previous or
// name@sha256:<digest> refers to and loads its profile. It returns nil when
// target is no such reference, or names a channel of something not in the store.
func (m *Manager) ResolveImage(ctx context.Context, target string) (*Image, *profile.Profile, error) {
	name, channel, _ := strings.Cut(strings.TrimSpace(target), "@")
	byID := strings.HasPrefix(channel, imageIDPrefix)
	if !byID && channel != ChannelLatest && channel != ChannelPrevious {
		return nil, nil, nil
	}
	var img *Image
	var p *profile.Profile
	err := m.store.immediate(ctx, func(conn *sql.Conn) error {
		all, err := m.store.listImages(ctx, conn)
		if err != nil {
			return err
		}
		known := byID
		for _, i := range all {
			if i.Name != name {
				continue
			}
			known = true
			if i.ID == channel || slices.Contains(i.Channels, channel) {
				// A cleanup deletes files only after their record, so they are
				// still complete here.
				img = &i
				p, err = profile.LoadFile(filepath.Join(i.Path, profile.DefaultFilename))
				return err
			}
		}
		if known {
			return fmt.Errorf("%w: %s", ErrImageNotFound, target)
		}
		return nil
	})
	if err != nil || img == nil {
		return nil, nil, err
	}
	p.Channel = channel
	return img, p, nil
}

// GCImages removes images that no channel and no active session uses, oldest
// first, until the store takes at most maxBytes. It also removes what
// interrupted additions and cleanups left in the store.
func (m *Manager) GCImages(ctx context.Context, maxBytes int64) (*ImageGCResult, error) {
	if maxBytes < 0 {
		return nil, fmt.Errorf("%w: max bytes must be >= 0", ErrInvalidOption)
	}
	if err := m.reconcileAll(); err != nil {
		return nil, err
	}
	before, err := freeBytes(m.store.imagesDir)
	if err != nil {
		return nil, fmt.Errorf("measure free space: %w", err)
	}

	res := &ImageGCResult{FreeBytesBefore: before}
	// Opening a session checks the record of its image in a transaction too, so
	// an image is either in use here or can no longer be opened.
	err = m.store.immediate(ctx, func(conn *sql.Conn) error {
		res.Removed, res.Kept, res.StoreBytes = []Image{}, []Image{}, 0
		images, err := m.store.listImages(ctx, conn)
		if err != nil {
			return err
		}
		for _, img := range images {
			res.StoreBytes += img.Bytes
		}
		for _, img := range images {
			if img.protected() || (maxBytes > 0 && res.StoreBytes <= maxBytes) {
				res.Kept = append(res.Kept, img)
				continue
			}
			if _, err := conn.ExecContext(ctx, "DELETE FROM images WHERE id = ?", img.ID); err != nil {
				return err
			}
			res.StoreBytes -= img.Bytes
			res.Removed = append(res.Removed, img)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("select unused images: %w", err)
	}
	res.OverBudget = maxBytes > 0 && res.StoreBytes > maxBytes

	removed, err := m.removeUnusedDirs(ctx, m.store.imagesDir, "img_", func(ctx context.Context, conn *sql.Conn) ([]string, error) {
		images, err := m.store.listImages(ctx, conn)
		recorded := make([]string, len(images))
		for i, img := range images {
			recorded[i] = img.Path
		}
		return recorded, err
	})
	if err != nil {
		return nil, fmt.Errorf("remove unused images: %w", err)
	}
	for _, dir := range removed {
		if !slices.ContainsFunc(res.Removed, func(i Image) bool { return i.Path == dir }) {
			res.Leftovers++
		}
	}

	if res.FreeBytesAfter, err = freeBytes(m.store.imagesDir); err != nil {
		return nil, fmt.Errorf("measure free space: %w", err)
	}
	res.FreedBytes = res.FreeBytesAfter - res.FreeBytesBefore
	return res, nil
}

// removeUnusedDirs deletes the directories in parent that newLockedDir created
// with prefix, except those that listUsed returns or a process still holds.
func (m *Manager) removeUnusedDirs(ctx context.Context, parent, prefix string, listUsed func(context.Context, *sql.Conn) ([]string, error)) ([]string, error) {
	locks := map[string]*os.File{}
	defer func() {
		for _, lock := range locks {
			_ = lock.Close()
		}
	}()
	err := m.store.immediate(ctx, func(conn *sql.Conn) error {
		used, err := listUsed(ctx, conn)
		if err != nil {
			return err
		}
		entries, err := os.ReadDir(parent)
		if err != nil {
			return err
		}
		for _, e := range entries {
			dir := filepath.Join(parent, e.Name())
			if !e.IsDir() || !strings.HasPrefix(e.Name(), prefix) || locks[dir] != nil || slices.Contains(used, dir) {
				continue
			}
			lock, err := LockDir(dir)
			if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			locks[dir] = lock
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var removed []string
	for dir := range locks {
		if err := ctx.Err(); err != nil {
			return removed, err
		}
		releaseBlocks(dir)
		if err := RemoveDirForce(dir); err != nil {
			return removed, err
		}
		removed = append(removed, dir)
	}
	return removed, nil
}

// releaseBlocks empties the files below dir. XFS returns the space of a deleted
// file some time later, but that of a truncated one at once, so the free space
// can be measured. Files that somebody has linked elsewhere keep their content.
func releaseBlocks(dir string) {
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink == 1 && os.Chmod(path, 0o600) == nil {
			_ = os.Truncate(path, 0)
		}
		return nil
	})
}

func (s *store) findImage(ctx context.Context, conn *sql.Conn, name, id string) (*Image, error) {
	images, err := s.listImages(ctx, conn)
	if err != nil {
		return nil, err
	}
	for _, img := range images {
		if img.Name == name && img.ID == id {
			return &img, nil
		}
	}
	return nil, fmt.Errorf("%w: %s@%s", ErrImageNotFound, name, id)
}

// listImages reads the images with everything that protects them.
func (s *store) listImages(ctx context.Context, conn *sql.Conn) ([]Image, error) {
	channels, err := groupedColumn(ctx, conn, "SELECT image_id, channel FROM image_channels ORDER BY channel")
	if err != nil {
		return nil, err
	}
	sessions, err := groupedColumn(ctx, conn, "SELECT image_id, id FROM sessions WHERE image_id != '' AND state IN ('starting', 'running') ORDER BY id")
	if err != nil {
		return nil, err
	}
	rows, err := conn.QueryContext(ctx, "SELECT id, name, dir, bytes, created_at FROM images ORDER BY rowid")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	images := []Image{}
	for rows.Next() {
		img := Image{Channels: []string{}, Sessions: []string{}}
		var dir, created string
		if err := rows.Scan(&img.ID, &img.Name, &dir, &img.Bytes, &created); err != nil {
			return nil, err
		}
		if img.CreatedAt, err = time.Parse(time.RFC3339Nano, created); err != nil {
			return nil, err
		}
		img.Path = filepath.Join(s.imagesDir, dir)
		img.Channels = append(img.Channels, channels[img.ID]...)
		img.Sessions = append(img.Sessions, sessions[img.ID]...)
		images = append(images, img)
	}
	return images, rows.Err()
}

func groupedColumn(ctx context.Context, conn *sql.Conn, query string) (map[string][]string, error) {
	rows, err := conn.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	grouped := map[string][]string{}
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		grouped[key] = append(grouped[key], value)
	}
	return grouped, rows.Err()
}

// copyTree copies the content of src into the existing directory dst and
// returns a digest of the names, modes and content that it wrote.
func copyTree(ctx context.Context, src, dst string) (string, error) {
	h := sha256.New()
	modes := map[string]fs.FileMode{}
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		perm := info.Mode().Perm()
		switch {
		case d.IsDir():
			modes[target] = perm
			fmt.Fprintf(h, "dir %q %o\n", rel, perm)
			return os.Mkdir(target, 0o700)
		case d.Type()&fs.ModeSymlink != 0:
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			fmt.Fprintf(h, "link %q %q\n", rel, link)
			return os.Symlink(link, target)
		case d.Type().IsRegular():
			if err := copyFile(path, target, perm); err != nil {
				return err
			}
			// Hash the copy, which is what sessions will run.
			sum, err := hashFileSHA256(target)
			if err != nil {
				return err
			}
			fmt.Fprintf(h, "file %q %o %s\n", rel, perm, sum)
			return nil
		}
		return fmt.Errorf("%w: %s is not a file, directory or symbolic link", ErrInvalidImage, path)
	})
	if err != nil {
		return "", fmt.Errorf("copy image: %w", err)
	}
	// Last, because a read-only directory accepts no files.
	for path, perm := range modes {
		if err := os.Chmod(path, perm|0o500); err != nil {
			return "", fmt.Errorf("copy image: %w", err)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// copyFile lets the kernel share the data blocks where the file system can.
func copyFile(src, dst string, perm fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = io.Copy(out, in); err == nil {
		err = out.Chmod(perm | 0o400)
	}
	return errors.Join(err, out.Close())
}

// allocatedBytes skips what disappears meanwhile or cannot be read.
func allocatedBytes(root string) (int64, error) {
	var total int64
	err := filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
			return nil
		}
		if err != nil {
			return err
		}
		info, err := d.Info()
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			total += int64(st.Blocks) * 512
		}
		return nil
	})
	return total, err
}

// LockDir takes an exclusive lock on a directory. It fails with EWOULDBLOCK
// when another process holds it. Closing the file or exiting releases it.
func LockDir(path string) (*os.File, error) { return lockDir(path, syscall.LOCK_EX) }

func lockDir(path string, how int) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// freeBytes measures free space after pending changes have reached the disk.
func freeBytes(path string) (int64, error) {
	if err := syncFilesystem(path); err != nil {
		return 0, err
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Bfree) * int64(st.Bsize), nil
}

// syncFilesystem writes pending changes of the file system that holds path.
func syncFilesystem(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return unix.Syncfs(int(f.Fd()))
}
