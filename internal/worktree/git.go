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

// copyCommit creates a repository in target that has only the current commit,
// without its history, and the index. It has no remotes, hooks or settings of
// the source, which can hold credentials.
func (g git) copyCommit(ctx context.Context, target string, index []entry) (head, branch string, err error) {
	format, err := g.run(ctx, nil, "rev-parse", "--show-object-format")
	if err != nil {
		return "", "", err
	}
	var exit *exec.ExitError
	if out, err := g.run(ctx, nil, "symbolic-ref", "--quiet", "HEAD"); err == nil {
		branch = strings.TrimSpace(string(out))
	} else if !errors.As(err, &exit) { // HEAD is detached.
		return "", "", err
	}
	if out, err := g.run(ctx, nil, "rev-parse", "--verify", "--quiet", "HEAD^{commit}"); err == nil {
		head = strings.TrimSpace(string(out))
	} else if !errors.As(err, &exit) { // There is no commit yet.
		return "", "", err
	}

	gitDir := filepath.Join(target, ".git")
	copied := git{dir: target, env: []string{"GIT_DIR=" + gitDir, "GIT_WORK_TREE=" + target}}
	if _, err := (git{dir: target}).run(ctx, nil, "init", "--quiet", "--template=", "--object-format="+strings.TrimSpace(string(format))); err != nil {
		return "", "", err
	}
	// The index refers to it for files that are only meant to be added, and the
	// source does not have to contain it.
	empty, err := copied.run(ctx, nil, "hash-object", "-w", "--stdin")
	if err != nil {
		return "", "", err
	}

	var objects bytes.Buffer
	if head != "" {
		out, err := g.run(ctx, nil, "rev-list", "--objects", "--no-walk", head)
		if err != nil {
			return "", "", err
		}
		objects.Write(out)
	}
	var entries, skipped bytes.Buffer
	for _, e := range index {
		fmt.Fprintf(&entries, "%s %s %s\t%s\x00", e.mode, e.object, e.stage, e.name)
		if e.skipped {
			fmt.Fprintf(&skipped, "%s\x00", e.name)
		}
		if e.mode != gitlinkMode && e.object != strings.TrimSpace(string(empty)) {
			fmt.Fprintln(&objects, e.object)
		}
	}
	// Without --stdout Git would write to the object directory of the source.
	pack, err := os.Create(filepath.Join(gitDir, "objects", "pack", "pack-snapshot.pack"))
	if err != nil {
		return "", "", err
	}
	err = g.write(ctx, pack, objects.Bytes(), "pack-objects", "--quiet", "--stdout", "--window=0", "--delta-base-offset")
	if err = errors.Join(err, pack.Close()); err != nil {
		return "", "", err
	}
	if _, err := copied.run(ctx, nil, "index-pack", pack.Name()); err != nil {
		return "", "", err
	}

	if head != "" {
		if err := os.WriteFile(filepath.Join(gitDir, "shallow"), []byte(head+"\n"), 0o644); err != nil {
			return "", "", err
		}
	}
	if branch != "" {
		if _, err := copied.run(ctx, nil, "symbolic-ref", "HEAD", branch); err != nil {
			return "", "", err
		}
	}
	if head != "" {
		if _, err := copied.run(ctx, nil, "update-ref", "HEAD", head); err != nil {
			return "", "", err
		}
	}
	if _, err := copied.run(ctx, entries.Bytes(), "update-index", "-z", "--index-info"); err != nil {
		return "", "", err
	}
	if skipped.Len() > 0 {
		if _, err := copied.run(ctx, skipped.Bytes(), "update-index", "-z", "--skip-worktree", "--stdin"); err != nil {
			return "", "", err
		}
	}
	return head, strings.TrimPrefix(branch, "refs/heads/"), nil
}
