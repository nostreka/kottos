package worktree

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/kottos/internal/remote"
	"github.com/nostreka/kottos/internal/session"
)

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "protocol.file.allow=always"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func newRepository(t *testing.T, files map[string]string) string {
	t.Helper()
	for _, name := range []string{"GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"} {
		t.Setenv(name, "Test")
	}
	for _, name := range []string{"GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"} {
		t.Setenv(name, "test@example.com")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "init", "-q", "-b", "main")
	// A commit starts maintenance in the background, whose files come and go.
	runGit(t, root, "config", "maintenance.auto", "false")
	write(t, root, files)
	commit(t, root)
	return root
}

func commit(t *testing.T, root string) {
	t.Helper()
	runGit(t, root, "add", "-A")
	runGit(t, root, "commit", "-q", "--allow-empty", "-m", "change")
}

// state describes every file below root, also those of Git.
func state(t *testing.T, root string) string {
	t.Helper()
	var names []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(root, path)
		names = append(names, rel)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	sum, err := digest(context.Background(), root, names)
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

func take(t *testing.T, dir string) (*Snapshot, error) {
	t.Helper()
	before := state(t, dir)
	s, err := Take(context.Background(), dir, DefaultMaxBytes)
	if s != nil {
		t.Cleanup(s.Close)
	}
	if state(t, dir) != before {
		t.Error("the source has changed")
	}
	return s, err
}

func copyOf(t *testing.T, dir string) (*Snapshot, string) {
	t.Helper()
	s, err := take(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "copy")
	if err := s.Copy(context.Background(), out); err != nil {
		t.Fatal(err)
	}
	return s, out
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func expectMissing(t *testing.T, root string, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := os.Lstat(filepath.Join(root, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: expected no file, got %v", name, err)
		}
	}
}

func TestCopyHasTheFilesAsTheyAre(t *testing.T) {
	root := newRepository(t, map[string]string{
		".gitignore": "ignored/\n*.log\n", "kept": "1", "changed": "old", "deleted": "x", "staged": "old",
		"was-file": "x", "was-dir/a": "x", "tool": "#!/bin/sh\n", "forced.log": "tracked although ignored",
		"re-added": "x", "re-added-empty": "",
	})
	runGit(t, root, "add", "-f", "forced.log")
	commit(t, root)
	binary := string([]byte{0, 1, 2, 0xff, '\r', '\n', 0})
	write(t, root, map[string]string{
		"changed": "new", "staged": "in the index", "new\nname/żółć": "untracked", "binary": binary,
		"ignored/big": "no", "trace.log": "no", "read-only": "r", "meant": "to be added",
	})
	runGit(t, root, "add", "staged")
	write(t, root, map[string]string{"staged-empty": "", "[a]*": "pattern", "meant-tool": "x"})
	if err := os.Chmod(filepath.Join(root, "meant-tool"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "add", "staged-empty")
	runGit(t, root, "rm", "-q", "--cached", "re-added", "re-added-empty")
	runGit(t, root, "--literal-pathspecs", "add", "-N", "meant", "meant-tool", "[a]*", "re-added", "re-added-empty")
	write(t, root, map[string]string{"staged": "after the index"})
	for _, name := range []string{"deleted", "was-file", "was-dir/a", "was-dir"} {
		if err := os.Remove(filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	write(t, root, map[string]string{"was-file/inside": "y", "elsewhere/a": "through the link"})
	if err := errors.Join(
		os.Symlink("elsewhere", filepath.Join(root, "was-dir")),
		os.Chmod(filepath.Join(root, "tool"), 0o755),
		os.Chmod(filepath.Join(root, "read-only"), 0o400),
	); err != nil {
		t.Fatal(err)
	}
	gitView := func(dir string) string {
		return strings.Join([]string{
			runGit(t, dir, "--no-optional-locks", "status", "--porcelain=v2", "--branch"),
			runGit(t, dir, "--no-optional-locks", "diff", "--cached"),
			runGit(t, dir, "--no-optional-locks", "diff"),
			runGit(t, dir, "ls-files", "--stage"),
		}, "\n---\n")
	}
	want := gitView(root)

	s, out := copyOf(t, filepath.Join(root, "elsewhere"))
	if s.Source != root || s.Path != out || s.Branch != "main" || s.Head != runGit(t, root, "rev-parse", "HEAD") {
		t.Errorf("unexpected snapshot %+v", s)
	}
	for name, want := range map[string]string{
		"kept": "1", "changed": "new", "staged": "after the index", "new\nname/żółć": "untracked",
		"binary": binary, "forced.log": "tracked although ignored", "was-file/inside": "y",
	} {
		if got := read(t, filepath.Join(out, name)); got != want {
			t.Errorf("%q: got %q, want %q", name, got, want)
		}
	}
	expectMissing(t, out, "deleted", "ignored", "trace.log")
	if link, err := os.Readlink(filepath.Join(out, "was-dir")); err != nil || link != "elsewhere" {
		t.Errorf("link: %q, %v", link, err)
	}
	for name, want := range map[string]fs.FileMode{"tool": 0o755, "read-only": 0o400, ".": 0o700} {
		if info, err := os.Stat(filepath.Join(out, name)); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %o (%v)", name, info.Mode(), want, err)
		}
	}

	// Git in the copy sees the same commit, index and changes.
	if got := runGit(t, out, "show", ":staged"); got != "in the index" {
		t.Errorf("index: %q", got)
	}
	if got := runGit(t, out, "rev-parse", "HEAD"); got != s.Head {
		t.Errorf("HEAD: %s, want %s", got, s.Head)
	}
	if got := gitView(out); got != want {
		t.Errorf("Git in the copy:\n%s\nwant:\n%s", got, want)
	}
	runGit(t, out, "fsck", "--strict")
}

func TestCopyOfTwoWorktrees(t *testing.T) {
	root := newRepository(t, map[string]string{"file": "base"})
	runGit(t, root, "config", "http.extraHeader", "Authorization: private")
	runGit(t, root, "remote", "add", "origin", "https://user:private@example.com/repo")
	other := filepath.Join(filepath.Dir(root), "other-worktree")
	runGit(t, root, "worktree", "add", "-q", "-b", "other", other)
	t.Cleanup(func() { _ = os.RemoveAll(other) })
	write(t, root, map[string]string{"file": "first"})
	write(t, other, map[string]string{"file": "second", "local": "commit that is nowhere else"})
	commit(t, other)
	write(t, other, map[string]string{"file": "third"})

	first, firstOut := copyOf(t, root)
	second, secondOut := copyOf(t, other)
	if first.SHA256 == second.SHA256 || first.Head == second.Head || second.Branch != "other" {
		t.Errorf("the worktrees are mixed up: %+v %+v", first, second)
	}
	if a, b := read(t, filepath.Join(firstOut, "file")), read(t, filepath.Join(secondOut, "file")); a != "first" || b != "third" {
		t.Errorf("got %q and %q", a, b)
	}
	if got := runGit(t, secondOut, "show", "HEAD:local"); got != "commit that is nowhere else" {
		t.Errorf("local commit: %q", got)
	}
	if config := read(t, filepath.Join(firstOut, ".git", "config")); strings.Contains(config, "private") {
		t.Errorf("credentials in the copy:\n%s", config)
	}
	// The same files have the same digest.
	again, _ := copyOf(t, other)
	if again.SHA256 != second.SHA256 {
		t.Error("the digest is not stable")
	}
}

func TestCopyWithoutCommitDetachedAndSparse(t *testing.T) {
	root := newRepository(t, map[string]string{"in/file": "1", "left-out/file": "2"})
	runGit(t, root, "checkout", "-q", "--detach")
	runGit(t, root, "sparse-checkout", "set", "in")
	s, out := copyOf(t, root)
	if s.Branch != "" || runGit(t, out, "rev-parse", "HEAD") != s.Head {
		t.Errorf("unexpected snapshot %+v", s)
	}
	expectMissing(t, out, "left-out")
	if cmd := exec.Command("git", "-C", out, "symbolic-ref", "-q", "HEAD"); cmd.Run() == nil {
		t.Error("HEAD of the copy is on a branch")
	}
	if branches := runGit(t, out, "for-each-ref"); branches != "" {
		t.Errorf("the copy has branches:\n%s", branches)
	}
	if status := runGit(t, out, "status", "--porcelain"); status != "" {
		t.Errorf("status of a sparse checkout:\n%s", status)
	}

	empty := t.TempDir()
	runGit(t, empty, "init", "-q", "--object-format=sha256", "-b", "main")
	write(t, empty, map[string]string{"file": "1"})
	s, out = copyOf(t, empty)
	if s.Head != "" || s.Files != 1 || runGit(t, out, "status", "--porcelain") != "?? file" {
		t.Errorf("unexpected snapshot %+v", s)
	}
}

func TestSubmodulesAndNestedRepositories(t *testing.T) {
	library := newRepository(t, map[string]string{"lib": "1", ".gitignore": "ignored\n"})
	root := newRepository(t, map[string]string{"main": "1"})
	runGit(t, root, "submodule", "--quiet", "add", library, "deps/lib")
	commit(t, root)
	runGit(t, root, "clone", "-q", library, "nested")
	write(t, root, map[string]string{"deps/lib/lib": "changed", "deps/lib/ignored": "no", "nested/new": "n"})

	_, out := copyOf(t, root)
	if got := read(t, filepath.Join(out, "deps/lib/lib")); got != "changed" {
		t.Errorf("submodule: %q", got)
	}
	if got := read(t, filepath.Join(out, "nested/new")); got != "n" {
		t.Errorf("nested repository: %q", got)
	}
	expectMissing(t, out, "deps/lib/ignored")
	if got, want := runGit(t, out, "status", "--porcelain"), runGit(t, root, "status", "--porcelain"); got != want {
		t.Errorf("status:\n%s\nwant:\n%s", got, want)
	}

	runGit(t, root, "submodule", "--quiet", "deinit", "-f", "deps/lib")
	if _, err := take(t, root); !errors.Is(err, ErrIncomplete) || !strings.Contains(err.Error(), "deps/lib") {
		t.Errorf("missing submodule: %v", err)
	}
}

func TestRefusals(t *testing.T) {
	expect := func(t *testing.T, root string, want error, text string) {
		t.Helper()
		s, err := take(t, root)
		if s != nil || !errors.Is(err, want) || !strings.Contains(err.Error(), text) {
			t.Errorf("got %v, want %v with %q", err, want, text)
		}
	}
	t.Run("conflict", func(t *testing.T) {
		root := newRepository(t, map[string]string{"file": "base"})
		runGit(t, root, "checkout", "-q", "-b", "other")
		write(t, root, map[string]string{"file": "theirs"})
		commit(t, root)
		runGit(t, root, "checkout", "-q", "main")
		write(t, root, map[string]string{"file": "ours"})
		commit(t, root)
		cmd := exec.Command("git", "merge", "other")
		cmd.Dir = root
		if cmd.Run() == nil {
			t.Fatal("expected a conflict")
		}
		expect(t, root, ErrIncomplete, `conflicts in "file"`)
		write(t, root, map[string]string{"file": "resolved"})
		runGit(t, root, "add", "file")
		if _, err := take(t, root); err != nil {
			t.Errorf("after resolving: %v", err)
		}
	})
	t.Run("secrets", func(t *testing.T) {
		root := newRepository(t, map[string]string{"file": "1", "tracked.pem": "public"})
		write(t, root, map[string]string{"app/.env.local": "KEY=1", ".env.example": "KEY="})
		expect(t, root, ErrSecretFiles, `"app/.env.local"`)
		write(t, root, map[string]string{".git/info/exclude": ".env.local\n"})
		_, out := copyOf(t, root)
		expectMissing(t, out, "app/.env.local")
	})
	t.Run("lfs", func(t *testing.T) {
		pointer := lfsPointer + "v1\noid sha256:00\nsize 1\n"
		root := newRepository(t, map[string]string{"fixture": pointer})
		if _, err := take(t, root); err != nil {
			t.Errorf("a file that only looks like a pointer: %v", err)
		}
		write(t, root, map[string]string{".gitattributes": "*.bin filter=lfs\n", "data/model.bin": pointer})
		expect(t, root, ErrIncomplete, `"data/model.bin"`)
		write(t, root, map[string]string{"data/model.bin": "content"})
		if _, err := take(t, root); err != nil {
			t.Errorf("a downloaded file: %v", err)
		}
	})
	t.Run("size", func(t *testing.T) {
		root := newRepository(t, map[string]string{"small": "1"})
		write(t, root, map[string]string{"large": strings.Repeat("x", 5000)})
		_, err := Take(context.Background(), root, 5000)
		if !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), `are "large"`) {
			t.Errorf("got %v", err)
		}

		// Git objects count too, also of files that are not on disk and in
		// repositories inside the worktree.
		random := make([]byte, 300_000)
		_, _ = rand.Read(random)
		nested := newRepository(t, map[string]string{"large": string(random)})
		root = newRepository(t, map[string]string{"large": string(random)})
		runGit(t, root, "clone", "-q", nested, "nested")
		for _, name := range []string{"large", "nested/large"} {
			if err := os.Remove(filepath.Join(root, name)); err != nil {
				t.Fatal(err)
			}
		}
		for limit, want := range map[int64]string{200_000: "current commit", 500_000: "nested", 700_000: ""} {
			s, err := Take(context.Background(), root, limit)
			if want == "" {
				if err != nil {
					t.Errorf("limit %d: %v", limit, err)
				} else {
					s.Close()
				}
			} else if !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), want) {
				t.Errorf("limit %d: got %v, want %q", limit, err, want)
			}
		}
	})
	t.Run("no worktree", func(t *testing.T) {
		dir := t.TempDir()
		expect(t, dir, ErrNotWorktree, dir)
	})
}

func TestNothingToCopySendsNothingElse(t *testing.T) {
	root := newRepository(t, map[string]string{"only": "1"})
	runGit(t, root, "config", "http.extraHeader", "Authorization: private")
	write(t, root, map[string]string{".git/info/exclude": ".env\n", ".env": "private"})
	if err := os.Remove(filepath.Join(root, "only")); err != nil {
		t.Fatal(err)
	}
	s, err := take(t, root)
	if err != nil {
		t.Fatal(err)
	}
	var stream bytes.Buffer
	if err := remote.Pack(context.Background(), &stream, s.Items()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stream.String(), "private") {
		t.Error("the stream has an ignored file or the Git settings")
	}
	for tr := tar.NewReader(bytes.NewReader(stream.Bytes())); ; {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(hdr.Name, ".git/") {
			t.Errorf("unexpected entry %q", hdr.Name)
		}
	}
	_, out := copyOf(t, root)
	if got := runGit(t, out, "status", "--porcelain"); got != "D only" {
		t.Errorf("status: %q", got)
	}
}

func TestIncompleteCopyIsRemoved(t *testing.T) {
	root := newRepository(t, map[string]string{"dir/file": strings.Repeat("content\n", 1000)})
	s, err := take(t, root)
	if err != nil {
		t.Fatal(err)
	}
	var stream bytes.Buffer
	if err := remote.Pack(context.Background(), &stream, s.Items()); err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	out := filepath.Join(parent, "copy")
	expectNothing := func(what string) {
		t.Helper()
		if entries, err := os.ReadDir(parent); err != nil || len(entries) > 0 {
			t.Errorf("%s: left %v (%v)", what, entries, err)
		}
	}
	for _, n := range []int{0, 100, 3000, stream.Len() / 2, stream.Len() - 1} {
		if _, err := Receive(context.Background(), bytes.NewReader(stream.Bytes()[:n]), out, s.SHA256); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("cut after %d of %d bytes: %v", n, stream.Len(), err)
		}
		expectNothing("cut transfer")
	}

	// A file that changes between hashing and sending.
	write(t, root, map[string]string{"dir/file": strings.Repeat("CONTENT\n", 1000)})
	if err := s.Copy(context.Background(), out); !errors.Is(err, ErrChanged) {
		t.Errorf("changed file: %v", err)
	}
	expectNothing("changed file")
	if err := os.Remove(filepath.Join(root, "dir/file")); err != nil {
		t.Fatal(err)
	}
	if err := s.Copy(context.Background(), out); !errors.Is(err, ErrChanged) {
		t.Errorf("deleted file: %v", err)
	}
	expectNothing("deleted file")

	// What a killed process left is replaced, and a copy in progress is not.
	partial := filepath.Join(parent, ".copy.kottos-partial")
	write(t, partial, map[string]string{partialMarker: "", "tree/old": "x"})
	lock, err := session.LockDir(partial)
	if err != nil {
		t.Fatal(err)
	}
	receive := func() error {
		_, err := Receive(context.Background(), bytes.NewReader(stream.Bytes()), out, s.SHA256)
		return err
	}
	if err := receive(); err == nil || !strings.Contains(err.Error(), "in progress") {
		t.Errorf("parallel copy: %v", err)
	}
	if got := read(t, filepath.Join(partial, "tree/old")); got != "x" {
		t.Error("the copy in progress was touched")
	}
	_ = lock.Close()
	if err := receive(); err != nil {
		t.Errorf("after a killed copy: %v", err)
	}
	expectMissing(t, out, "old")
	if err := receive(); !errors.Is(err, session.ErrInvalidOption) {
		t.Errorf("existing directory: %v", err)
	}

	// Anything else with that name belongs to somebody else.
	for what, files := range map[string]map[string]string{
		"file":                {".copy.kottos-partial": "mine"},
		"directory":           {".copy.kottos-partial/mine": "mine"},
		"tree without marker": {".copy.kottos-partial/tree/mine": "mine"},
		"marker and more":     {".copy.kottos-partial/" + partialMarker: "", ".copy.kottos-partial/mine": "mine"},
	} {
		parent := t.TempDir()
		write(t, parent, files)
		before := state(t, parent)
		_, err := Receive(context.Background(), bytes.NewReader(stream.Bytes()), filepath.Join(parent, "copy"), s.SHA256)
		if !errors.Is(err, session.ErrInvalidOption) || !strings.Contains(err.Error(), "in the way") {
			t.Errorf("%s: %v", what, err)
		}
		if state(t, parent) != before {
			t.Errorf("%s: it was changed", what)
		}
	}
	// A process killed right at the start leaves an empty directory.
	parent = t.TempDir()
	if err := os.Mkdir(filepath.Join(parent, ".copy.kottos-partial"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Receive(context.Background(), bytes.NewReader(stream.Bytes()), filepath.Join(parent, "copy"), s.SHA256); err != nil {
		t.Errorf("empty leftover: %v", err)
	}
}

func TestProjectName(t *testing.T) {
	for address, want := range map[string]string{
		"https://github.com/example/app.git":          "github.com/example/app",
		"https://user:secret@github.com/example/app":  "github.com/example/app",
		"git@github.com:example/app.git":              "github.com/example/app",
		"ssh://git@github.com/example/app.git":        "github.com/example/app",
		"ssh://git@example.com:2222/example/app.git/": "example.com:2222/example/app",
		"ada@example.com:app.git":                     "ada@example.com/app",
		"bob@example.com:app.git":                     "bob@example.com/app",
		"/srv/git/app.git":                            "/srv/git/app.git",
		"file:///srv/git/app.git":                     "/srv/git/app.git",
		// These do not identify a repository.
		"../upstream.git":                     "",
		"./a:b/upstream.git":                  "",
		"file://../upstream.git":              "",
		"https://example.com/git?repo=secret": "",
	} {
		if got := projectName(address); got != want {
			t.Errorf("%s: got %q, want %q", address, got, want)
		}
	}
}

// The same relative address means another repository in another place.
func TestProjectWithRelativeOrigin(t *testing.T) {
	ctx := context.Background()
	git := func(dir string, args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=Test", "-c", "user.email=test@example.com"}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	project := func(dir string) string {
		t.Helper()
		name, err := Project(ctx, dir)
		if err != nil || name == "" {
			t.Fatalf("%s: %q, %v", dir, name, err)
		}
		return name
	}
	one, two, other := filepath.Join(t.TempDir(), "app"), filepath.Join(t.TempDir(), "app"), filepath.Join(t.TempDir(), "deep", "worktree")
	for _, dir := range []string{one, two} {
		git(".", "init", "-q", dir)
		git(dir, "commit", "-q", "--allow-empty", "-m", "first")
		git(dir, "remote", "add", "origin", "../upstream.git")
	}
	git(one, "worktree", "add", "-q", "-b", "other", other)
	if project(one) == project(two) {
		t.Errorf("both are %s", project(one))
	}
	if project(one) != project(other) {
		t.Errorf("the worktree is %s instead of %s", project(other), project(one))
	}
}
