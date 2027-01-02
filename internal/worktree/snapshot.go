// Package worktree copies the files of a Git worktree as they are now,
// including what is not committed.
package worktree

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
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

	"github.com/nostreka/kottos/internal/remote"
	"github.com/nostreka/kottos/internal/sandbox"
	"github.com/nostreka/kottos/internal/session"
)

// DefaultMaxBytes limits a snapshot unless the caller sets another limit.
const DefaultMaxBytes = 1 << 30

var (
	ErrNotWorktree = errors.New("not a Git worktree")
	// ErrIncomplete means that the worktree lacks content that it refers to.
	ErrIncomplete = errors.New("the worktree is incomplete")
	// ErrSecretFiles refuses new files that usually hold credentials.
	ErrSecretFiles = errors.New("files that may hold secrets are neither tracked nor ignored")
	ErrTooLarge    = errors.New("the worktree is too large")
	// ErrChanged means that the copy is not what was there at the start.
	ErrChanged = errors.New("the worktree could not be copied unchanged")
)

// Snapshot describes the files of a worktree at one moment.
type Snapshot struct {
	// Path is where the copy is.
	Path   string `json:"path"`
	Source string `json:"source"`
	Head   string `json:"head,omitempty"`
	Branch string `json:"branch,omitempty"`
	// SHA256 is the digest of the names, modes and content of the files. It
	// leaves out the Git repositories.
	SHA256 string `json:"sha256"`
	Files  int    `json:"files"`
	Bytes  int64  `json:"bytes"`

	// names is never nil, because remote.Pack would then send everything.
	names []string
	git   []remote.Item
	// packed counts the bytes of the Git objects in git.
	packed int64
	tmp    string
}

// Take lists and hashes the files of the worktree that contains dir: what Git
// tracks or would offer to add. It writes nothing there. Call Close afterwards.
func Take(ctx context.Context, dir string, maxBytes int64) (_ *Snapshot, err error) {
	root, err := toplevel(ctx, dir)
	if err != nil {
		return nil, err
	}
	// Never send all of somebody's home directory by mistake.
	if err := sandbox.CheckShared(root); err != nil {
		return nil, err
	}
	s := &Snapshot{Source: root, names: []string{}}
	if s.tmp, err = os.MkdirTemp("", "kottos-snapshot-"); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			s.Close()
		}
	}()
	c := collector{root: root, names: map[string]fs.FileInfo{}, maxBytes: maxBytes}
	if s.Head, s.Branch, err = c.addRepository(ctx, s, "."); err != nil {
		return nil, err
	}
	if err := c.check(ctx, s); err != nil {
		return nil, err
	}
	s.SHA256, err = digest(ctx, root, s.names)
	return s, err
}

// Close removes temporary files. The copy and the source stay.
func (s *Snapshot) Close() { _ = os.RemoveAll(s.tmp) }

// HasDir reports whether the directory, relative to Source, is in the copy.
func (s *Snapshot) HasDir(name string) bool {
	return name == "." || slices.Contains(s.names, name)
}

// Items returns what remote.Pack has to send.
func (s *Snapshot) Items() []remote.Item {
	return append([]remote.Item{{Name: ".", Path: s.Source, Files: s.names}}, s.git...)
}

// Projects names the repository of the worktree and those inside it, all of
// which Items sends.
func (s *Snapshot) Projects(ctx context.Context) ([]string, error) {
	var projects []string
	for _, item := range s.git {
		project, err := Project(ctx, filepath.Join(s.Source, filepath.Dir(item.Name)))
		if err != nil {
			return nil, err
		}
		projects = append(projects, project)
	}
	return projects, nil
}

// collector gathers the files of a worktree and the repositories inside it.
type collector struct {
	root string
	// names holds files, links and the directories above them.
	names    map[string]fs.FileInfo
	secrets  []string
	maxBytes int64
}

// addRepository adds the files of the repository at rel and a small repository
// with its current commit and index.
func (c *collector) addRepository(ctx context.Context, s *Snapshot, rel string) (head, branch string, err error) {
	g := git{dir: filepath.Join(c.root, rel)}
	index, err := g.index(ctx)
	if err != nil {
		return "", "", err
	}
	var conflicts, nested, missing []string
	for _, e := range index {
		name := filepath.Join(rel, e.name)
		if e.stage != "0" {
			conflicts = append(conflicts, name)
			continue
		}
		found, err := c.add(name)
		if err != nil {
			return "", "", err
		}
		if found == nil || !found.IsDir() {
			continue
		}
		if e.mode != gitlinkMode {
			// A directory has replaced the file. Its files are listed below.
			continue
		}
		path := filepath.Join(c.root, name)
		if top, err := toplevel(ctx, path); err != nil || top != path {
			missing = append(missing, name)
			continue
		}
		nested = append(nested, name)
	}
	if len(conflicts) > 0 {
		return "", "", fmt.Errorf("%w: unresolved conflicts in %s", ErrIncomplete, list(slices.Compact(conflicts)))
	}
	if len(missing) > 0 {
		return "", "", fmt.Errorf("%w: submodules are not checked out, run `git submodule update --init`: %s", ErrIncomplete, list(missing))
	}

	untracked, err := g.run(ctx, nil, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return "", "", err
	}
	for _, name := range split(untracked) {
		repository := strings.HasSuffix(name, "/")
		name = filepath.Join(rel, name)
		if found, err := c.add(name); err != nil {
			return "", "", err
		} else if found == nil {
			continue
		}
		if repository {
			nested = append(nested, name)
		} else if mayHoldSecret(name) {
			c.secrets = append(c.secrets, name)
		}
	}

	target, err := os.MkdirTemp(s.tmp, "repository-")
	if err != nil {
		return "", "", err
	}
	// All repositories share the limit.
	left := c.maxBytes - s.packed
	head, branch, packed, err := g.copyCommit(ctx, target, index, left)
	if errors.Is(err, errLimit) {
		return "", "", fmt.Errorf("%w: the files of the current commit and the index in %s take more than the limit of %d bytes, also when they are not on disk. Raise --max-bytes", ErrTooLarge, g.dir, c.maxBytes)
	}
	if err != nil {
		return "", "", err
	}
	s.packed += packed
	s.git = append(s.git, remote.Item{Name: filepath.Join(rel, ".git"), Path: filepath.Join(target, ".git")})
	for _, name := range nested {
		if _, _, err := c.addRepository(ctx, s, name); err != nil {
			return "", "", fmt.Errorf("%s: %w", name, err)
		}
	}
	return head, branch, nil
}

// add records a path with its parent directories. It returns nil for one that
// does not exist, also because a parent is now a link or a file.
func (c *collector) add(name string) (fs.FileInfo, error) {
	if dir := filepath.Dir(name); dir != "." {
		parent, err := c.add(dir)
		if parent == nil || err != nil {
			return nil, err
		}
		if !parent.IsDir() {
			return nil, nil
		}
	}
	if info, ok := c.names[name]; ok {
		return info, nil
	}
	info, err := os.Lstat(filepath.Join(c.root, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c.names[name] = info
	return info, nil
}

// check refuses files that should not be sent and completes s.
func (c *collector) check(ctx context.Context, s *Snapshot) error {
	if len(c.secrets) > 0 {
		return fmt.Errorf("%w: %s. Ignore them, for example in .git/info/exclude, or `git add` them to include them", ErrSecretFiles, list(c.secrets))
	}
	var files, pointers []string
	for name, info := range c.names {
		s.names = append(s.names, name)
		if info.IsDir() {
			continue
		}
		s.Files++
		if !info.Mode().IsRegular() {
			continue
		}
		s.Bytes += info.Size()
		files = append(files, name)
		if info.Size() < 1024 {
			data, err := os.ReadFile(filepath.Join(c.root, name))
			if err != nil {
				return err
			}
			if bytes.HasPrefix(data, []byte(lfsPointer)) {
				pointers = append(pointers, name)
			}
		}
	}
	slices.Sort(s.names)
	if s.Bytes+s.packed > c.maxBytes {
		slices.SortFunc(files, func(a, b string) int {
			return int(c.names[b].Size() - c.names[a].Size())
		})
		return fmt.Errorf("%w: %d bytes of files and %d bytes of Git objects, the limit is %d. The largest files are %s. Ignore what is not needed or raise --max-bytes", ErrTooLarge, s.Bytes, s.packed, c.maxBytes, list(files))
	}
	slices.Sort(pointers)
	var missing []string
	for _, name := range pointers {
		// A test can contain a file that only looks like a pointer.
		path := filepath.Join(c.root, name)
		attr, err := git{dir: filepath.Dir(path)}.run(ctx, nil, "check-attr", "-z", "filter", "--", filepath.Base(path))
		if err != nil {
			return err
		}
		if fields := split(attr); len(fields) == 3 && fields[2] == "lfs" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: Git LFS has not downloaded files, run `git lfs pull`: %s", ErrIncomplete, list(missing))
	}
	return nil
}

const lfsPointer = "version https://git-lfs.github.com/spec/"

// mayHoldSecret goes by the name only.
func mayHoldSecret(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	switch filepath.Ext(name) {
	case ".example", ".sample", ".template", ".pub":
		return false
	case ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".tfstate":
		return true
	}
	switch name {
	case ".env", ".envrc", ".netrc", ".npmrc", ".pypirc", ".git-credentials", "credentials", "credentials.json":
		return true
	}
	return strings.HasPrefix(name, ".env.") || strings.HasPrefix(name, "id_rsa") || strings.HasPrefix(name, "id_ed25519") || strings.HasPrefix(name, "id_ecdsa")
}

// list names the first few paths.
func list(paths []string) string {
	const limit = 5
	text := make([]string, 0, limit)
	for _, p := range paths[:min(len(paths), limit)] {
		text = append(text, fmt.Sprintf("%q", p))
	}
	if more := len(paths) - limit; more > 0 {
		text = append(text, fmt.Sprintf("and %d more", more))
	}
	return strings.Join(text, ", ")
}

// digest hashes sorted paths below root with their modes and content.
func digest(ctx context.Context, root string, names []string) (string, error) {
	h := sha256.New()
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		path := filepath.Join(root, name)
		info, err := os.Lstat(path)
		if err != nil {
			return "", err
		}
		switch perm := info.Mode().Perm(); {
		case info.IsDir():
			fmt.Fprintf(h, "dir %q %o\n", name, perm)
		case info.Mode()&fs.ModeSymlink != 0:
			link, err := os.Readlink(path)
			if err != nil {
				return "", err
			}
			fmt.Fprintf(h, "link %q %q\n", name, link)
		case info.Mode().IsRegular():
			sum, err := hashFile(path)
			if err != nil {
				return "", err
			}
			fmt.Fprintf(h, "file %q %o %s\n", name, perm, sum)
		default:
			return "", fmt.Errorf("%w: %s is not a file, directory or symbolic link", ErrIncomplete, path)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hashFile(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Copy writes the snapshot to the new directory out on this machine.
func (s *Snapshot) Copy(ctx context.Context, out string) error {
	r, w := io.Pipe()
	go func() {
		err := remote.Pack(ctx, w, s.Items())
		if err != nil {
			err = fmt.Errorf("%w: %w", ErrChanged, err)
		}
		_ = w.CloseWithError(err)
	}()
	path, err := Receive(ctx, r, out, s.SHA256)
	_ = r.Close()
	s.Path = path
	return err
}

// ReceiveBuffer is the size of the buffer in Receive. A bufio.Reader that has at
// least this size is used as it is, so the caller can read on after the files.
const ReceiveBuffer = 1 << 20

// Receive unpacks a snapshot into the new directory out and returns its
// absolute path. The directory appears only when it is complete and has the
// expected digest.
func Receive(ctx context.Context, r io.Reader, out, want string) (string, error) {
	out, err := filepath.Abs(out)
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(out); err == nil {
		return "", fmt.Errorf("%w: %s already exists", session.ErrInvalidOption, out)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("%w: %v", session.ErrInvalidOption, err)
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return "", fmt.Errorf("%w: %v", session.ErrInvalidOption, err)
	}
	partial, lock, err := newPartial(out)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	err = func() error {
		r := bufio.NewReaderSize(r, ReceiveBuffer)
		tree := filepath.Join(partial, partialTree)
		if err := os.Mkdir(tree, 0o700); err != nil {
			return err
		}
		if err := remote.Unpack(ctx, r, tree, true); err != nil {
			return fmt.Errorf("receive files: %w", err)
		}
		var names []string
		err := filepath.WalkDir(tree, func(path string, d fs.DirEntry, err error) error {
			if err != nil || path == tree {
				return err
			}
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			name, err := filepath.Rel(tree, path)
			names = append(names, name)
			return err
		})
		if err != nil {
			return err
		}
		slices.Sort(names)
		got, err := digest(ctx, tree, names)
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("%w: files changed meanwhile, try again", ErrChanged)
		}
		return os.Rename(tree, out)
	}()
	if err = errors.Join(err, session.RemoveDirForce(partial)); err != nil {
		return "", err
	}
	return out, nil
}

// A partial directory holds the marker and the tree that becomes the copy. The
// marker tells it from a directory of somebody else with the same name.
const (
	partialMarker = "kottos-snapshot"
	partialTree   = "tree"
)

// newPartial creates and locks the directory in which out is prepared. It
// replaces what a killed process or a restart of the machine has left there,
// and nothing else.
func newPartial(out string) (string, *os.File, error) {
	partial := filepath.Join(filepath.Dir(out), "."+filepath.Base(out)+".kottos-partial")
	busy := fmt.Errorf("%w: another copy to %s is in progress", session.ErrInvalidOption, out)
	if err := removeLeftover(partial); errors.Is(err, syscall.EWOULDBLOCK) {
		return "", nil, busy
	} else if err != nil {
		return "", nil, err
	}
	if err := os.Mkdir(partial, 0o700); errors.Is(err, fs.ErrExist) {
		return "", nil, busy
	} else if err != nil {
		return "", nil, err
	}
	lock, err := session.LockDir(partial)
	if err != nil {
		return "", nil, busy
	}
	// Another process may have removed the directory before it was locked.
	locked, err := lock.Stat()
	if err == nil {
		var now fs.FileInfo
		if now, err = os.Lstat(partial); err == nil && os.SameFile(locked, now) {
			if err := os.WriteFile(filepath.Join(partial, partialMarker), nil, 0o600); err != nil {
				_ = lock.Close()
				return "", nil, errors.Join(err, os.Remove(partial))
			}
			return partial, lock, nil
		}
	}
	_ = lock.Close()
	return "", nil, busy
}

// removeLeftover removes an abandoned partial directory. An empty one comes
// from a process that was killed before it wrote the marker.
func removeLeftover(partial string) error {
	info, err := os.Lstat(partial)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	foreign := fmt.Errorf("%w: %s is in the way and was not created by kottos", session.ErrInvalidOption, partial)
	if !info.IsDir() {
		return foreign
	}
	lock, err := session.LockDir(partial)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	entries, err := os.ReadDir(partial)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return os.Remove(partial)
	}
	marked := false
	for _, e := range entries {
		switch {
		case e.Name() == partialMarker && e.Type().IsRegular():
			marked = true
		case e.Name() == partialTree && e.IsDir():
		default:
			return foreign
		}
	}
	if !marked {
		return foreign
	}
	// The marker goes last, so that an interrupted removal can be repeated.
	if err := session.RemoveDirForce(filepath.Join(partial, partialTree)); err != nil {
		return err
	}
	return session.RemoveDirForce(partial)
}
