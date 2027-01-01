package worktree

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// gitlinkMode marks a submodule in the index.
const gitlinkMode = "160000"

// git runs commands in a directory.
type git struct {
	dir string
	env []string
}

// Git sets these for hooks. They would point every command at one repository.
var repositoryEnv = []string{
	"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR",
	"GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_PREFIX", "GIT_SHALLOW_FILE",
}

func (g git) run(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	var out bytes.Buffer
	err := g.write(ctx, &out, stdin, args...)
	return out.Bytes(), err
}

// write passes the output of a command to w.
func (g git) write(ctx context.Context, w io.Writer, stdin []byte, args ...string) error {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-c", "core.fsmonitor=false", "-c", "core.logAllRefUpdates=false"}, args...)...)
	cmd.Dir = g.dir
	cmd.Env = slices.DeleteFunc(os.Environ(), func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return slices.Contains(repositoryEnv, name)
	})
	// Without optional locks Git does not refresh the index of the source.
	cmd.Env = append(append(cmd.Env, "GIT_OPTIONAL_LOCKS=0"), g.env...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = w, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// split separates the entries of an answer to -z.
func split(out []byte) []string {
	if len(out) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
}

// entry is a line of the index.
type entry struct {
	mode, object, stage, name string
	// skipped files are left out by a sparse checkout.
	skipped bool
}

func (g git) index(ctx context.Context) ([]entry, error) {
	out, err := g.run(ctx, nil, "ls-files", "--stage", "-t", "-z")
	if err != nil {
		return nil, err
	}
	var index []entry
	for _, line := range split(out) {
		info, name, _ := strings.Cut(line, "\t")
		field := strings.Fields(info)
		if name == "" || len(field) != 4 {
			return nil, fmt.Errorf("unexpected answer from git ls-files: %q", line)
		}
		index = append(index, entry{field[1], field[2], field[3], name, field[0] == "S"})
	}
	return index, nil
}

func toplevel(ctx context.Context, dir string) (string, error) {
	out, err := git{dir: dir}.run(ctx, nil, "rev-parse", "--show-toplevel")
	root := strings.TrimSuffix(string(out), "\n")
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil || root == "" {
		return "", fmt.Errorf("%w: %s: %v", ErrNotWorktree, dir, err)
	}
	return root, nil
}

// errLimit stops a pack that exceeds its limit.
var errLimit = errors.New("limit exceeded")

// Project names the repository of the worktree at dir the same for all its
// worktrees and, if origin says where it comes from, for all its clones.
// Otherwise the name is the place of the repository on this machine.
func Project(ctx context.Context, dir string) (string, error) {
	g := git{dir: dir}
	if out, err := g.run(ctx, nil, "config", "--get", "remote.origin.url"); err == nil {
		if name := projectName(strings.TrimSpace(string(out))); name != "" {
			return name, nil
		}
	}
	out, err := g.run(ctx, nil, "rev-parse", "--path-format=absolute", "--git-common-dir")
	return strings.TrimSpace(string(out)), err
}

// projectName returns the address of a remote without protocol, password and
// the users that do not matter. It is empty when the address alone does not
// identify a repository.
func projectName(address string) string {
	protocol, name, hasProtocol := strings.Cut(address, "://")
	if !hasProtocol {
		name = address
	}
	host, path, _ := strings.Cut(name, "/")
	before, after, short := strings.Cut(host, ":") // user@host:path
	switch {
	case protocol == "file" || !hasProtocol && !short:
		if !filepath.IsAbs(name) {
			return "" // relative to each worktree
		}
		return filepath.Clean(name)
	case strings.Contains(name, "?"):
		return "" // may hold a secret as well as the name of the repository
	case !hasProtocol:
		host, path = before, strings.TrimSuffix(after+"/"+path, "/")
	}
	if at := strings.LastIndex(host, "@"); at >= 0 {
		user, _, _ := strings.Cut(host[:at], ":")
		host = host[at+1:]
		// With SSH, a path can start at the home directory of the user.
		if user != "git" && !strings.HasPrefix(protocol, "http") {
			host = user + "@" + host
		}
	}
	return host + "/" + strings.TrimSuffix(strings.TrimRight(path, "/"), ".git")
}

// limitWriter fails before it passes on more than left bytes.
type limitWriter struct {
	w        io.Writer
	left     int64
	exceeded bool
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.left {
		l.exceeded = true
		return 0, errLimit
	}
	l.left -= int64(len(p))
	return l.w.Write(p)
}

// intendedToAdd finds the files of `git add -N`. In the index they look like
// empty files, and only a comparison with the commit tells them apart.
func (g git) intendedToAdd(ctx context.Context, tree string) (map[string]bool, error) {
	changes := func(option string) (map[string]string, error) {
		out, err := g.run(ctx, nil, "diff-index", "--cached", "--no-renames", "--name-status", "-z", option, tree, "--")
		if err != nil {
			return nil, err
		}
		found := map[string]string{}
		for pair := range slices.Chunk(split(out), 2) {
			found[pair[len(pair)-1]] = pair[0]
		}
		return found, nil
	}
	visible, err := changes("--ita-visible-in-index")
	if err != nil {
		return nil, err
	}
	invisible, err := changes("--ita-invisible-in-index")
	if err != nil {
		return nil, err
	}
	intended := map[string]bool{}
	for _, names := range []map[string]string{visible, invisible} {
		for name := range names {
			if visible[name] != invisible[name] {
				intended[name] = true
			}
		}
	}
	return intended, nil
}

// addIntended repeats `git add -N` for entries of the source. Git wants files
// for it, so the worktree of the copy, which is not sent, gets empty ones.
func (g git) addIntended(ctx context.Context, intended []entry) error {
	var names bytes.Buffer
	for _, e := range intended {
		path := filepath.Join(g.dir, e.name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		var err error
		switch e.mode {
		case "120000":
			err = os.Symlink("target", path)
		case "100755":
			err = os.WriteFile(path, nil, 0o700)
		default:
			err = os.WriteFile(path, nil, 0o600)
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(&names, "%s\x00", e.name)
	}
	_, err := g.run(ctx, names.Bytes(), "--literal-pathspecs", "add", "--intent-to-add", "--force", "--pathspec-from-file=-", "--pathspec-file-nul")
	return err
}

// copyCommit creates a repository in target that has only the current commit,
// without its history, and the index. It has no remotes, hooks or settings of
// the source, which can hold credentials. Its objects take at most maxBytes, and
// packed says how much they take.
func (g git) copyCommit(ctx context.Context, target string, index []entry, maxBytes int64) (head, branch string, packed int64, err error) {
	format, err := g.run(ctx, nil, "rev-parse", "--show-object-format")
	if err != nil {
		return "", "", 0, err
	}
	var exit *exec.ExitError
	if out, err := g.run(ctx, nil, "symbolic-ref", "--quiet", "HEAD"); err == nil {
		branch = strings.TrimSpace(string(out))
	} else if !errors.As(err, &exit) { // HEAD is detached.
		return "", "", 0, err
	}
	if out, err := g.run(ctx, nil, "rev-parse", "--verify", "--quiet", "HEAD^{commit}"); err == nil {
		head = strings.TrimSpace(string(out))
	} else if !errors.As(err, &exit) { // There is no commit yet.
		return "", "", 0, err
	}

	gitDir := filepath.Join(target, ".git")
	copied := git{dir: target, env: []string{"GIT_DIR=" + gitDir, "GIT_WORK_TREE=" + target}}
	if _, err := (git{dir: target}).run(ctx, nil, "init", "--quiet", "--template=", "--object-format="+strings.TrimSpace(string(format))); err != nil {
		return "", "", 0, err
	}
	// The index refers to it for files that are only meant to be added, and the
	// source does not have to contain it.
	empty, err := copied.run(ctx, nil, "hash-object", "-w", "--stdin")
	if err != nil {
		return "", "", 0, err
	}

	var objects bytes.Buffer
	if head != "" {
		out, err := g.run(ctx, nil, "rev-list", "--objects", "--no-walk", head)
		if err != nil {
			return "", "", 0, err
		}
		objects.Write(out)
	}
	emptyObject := strings.TrimSpace(string(empty))
	var intended map[string]bool
	if slices.ContainsFunc(index, func(e entry) bool { return e.object == emptyObject }) {
		tree := head
		if tree == "" {
			out, err := copied.run(ctx, nil, "hash-object", "-t", "tree", "--stdin")
			if err != nil {
				return "", "", 0, err
			}
			tree = strings.TrimSpace(string(out))
		}
		if intended, err = g.intendedToAdd(ctx, tree); err != nil {
			return "", "", 0, err
		}
	}
	var entries, skipped bytes.Buffer
	var placeholders []entry
	for _, e := range index {
		if e.skipped {
			fmt.Fprintf(&skipped, "%s\x00", e.name)
		}
		if e.object == emptyObject && intended[e.name] {
			placeholders = append(placeholders, e)
			continue
		}
		fmt.Fprintf(&entries, "%s %s %s\t%s\x00", e.mode, e.object, e.stage, e.name)
		if e.mode != gitlinkMode && e.object != emptyObject {
			fmt.Fprintln(&objects, e.object)
		}
	}
	// Without --stdout Git would write to the object directory of the source.
	pack, err := os.Create(filepath.Join(gitDir, "objects", "pack", "pack-snapshot.pack"))
	if err != nil {
		return "", "", 0, err
	}
	limited := &limitWriter{w: pack, left: maxBytes}
	err = g.write(ctx, limited, objects.Bytes(), "pack-objects", "--quiet", "--stdout", "--window=0", "--delta-base-offset")
	if limited.exceeded {
		err = errLimit // Git itself only notices a closed pipe.
	}
	if err = errors.Join(err, pack.Close()); err != nil {
		return "", "", 0, err
	}
	if _, err := copied.run(ctx, nil, "index-pack", pack.Name()); err != nil {
		return "", "", 0, err
	}

	if head != "" {
		if err := os.WriteFile(filepath.Join(gitDir, "shallow"), []byte(head+"\n"), 0o644); err != nil {
			return "", "", 0, err
		}
	}
	if branch != "" {
		if _, err := copied.run(ctx, nil, "symbolic-ref", "HEAD", branch); err != nil {
			return "", "", 0, err
		}
	}
	if head != "" {
		args := []string{"update-ref", "HEAD", head}
		if branch == "" {
			// Otherwise Git would create the default branch.
			args = []string{"update-ref", "--no-deref", "HEAD", head}
		}
		if _, err := copied.run(ctx, nil, args...); err != nil {
			return "", "", 0, err
		}
	}
	if _, err := copied.run(ctx, entries.Bytes(), "update-index", "-z", "--index-info"); err != nil {
		return "", "", 0, err
	}
	if len(placeholders) > 0 {
		if err := copied.addIntended(ctx, placeholders); err != nil {
			return "", "", 0, err
		}
	}
	if skipped.Len() > 0 {
		if _, err := copied.run(ctx, skipped.Bytes(), "update-index", "-z", "--skip-worktree", "--stdin"); err != nil {
			return "", "", 0, err
		}
	}
	return head, strings.TrimPrefix(branch, "refs/heads/"), maxBytes - limited.left, nil
}
