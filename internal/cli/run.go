package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/nostreka/kottos/internal/remote"
	"github.com/nostreka/kottos/internal/sandbox"
	"github.com/nostreka/kottos/internal/session"
	"github.com/nostreka/kottos/internal/worktree"
)

// exitRunFailed tells a failure of kottos from one of the command, like env,
// timeout and docker do.
const exitRunFailed = 125

// commandRun describes a finished command and the files it ran on.
type commandRun struct {
	Command []string `json:"command"`
	Dir     string   `json:"dir"`
	sandbox.RunResult
	// Cache is absent with --no-cache.
	Cache      *runCache        `json:"cache,omitempty"`
	SameOutput []sandbox.Output `json:"same_output,omitempty"`
	Snapshot   *runSource       `json:"snapshot,omitempty"`
}

// runCache says which cache the command used.
type runCache struct {
	session.CacheKey
	// Reused is false for the first run with this cache.
	Reused bool `json:"reused"`
}

// runSource identifies the files, which are gone after the run.
type runSource struct {
	Source string `json:"source"`
	Head   string `json:"head,omitempty"`
	Branch string `json:"branch,omitempty"`
	SHA256 string `json:"sha256"`
	Files  int    `json:"files"`
	Bytes  int64  `json:"bytes"`
}

// runRequest is what the host has to know. It travels before the files instead
// of in the arguments, which other users of the host can see.
type runRequest struct {
	Command    []string          `json:"command"`
	Path       string            `json:"path"`
	Dir        string            `json:"dir"`
	Env        map[string]string `json:"env,omitempty"`
	SameOutput []sandbox.Output  `json:"same_output,omitempty"`
	// Project names the cache to use. It is empty with --no-cache.
	Project string `json:"project,omitempty"`
}

// prepareRun takes the snapshot of a run. The caller has to close it.
func prepareRun(ctx context.Context, flags parsedFlags) (*worktree.Snapshot, *runRequest, error) {
	usage := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{session.ErrInvalidOption}, args...)...)
	}
	if len(flags.Args) == 0 || flags.Args[0] == "" || flags.Args[0][0] == '-' {
		return nil, nil, usage("usage: kottos run [--env <name>[=<value>]]... [--same-output <command>]... [--no-cache] [--owner <name>] [--max-bytes <n>] [--policy <file>] [--state-dir <dir>] [--host <destination>] [--json] [--] <command> [<argument>...]")
	}
	req := &runRequest{Command: flags.Args, Env: map[string]string{}}
	for _, entry := range flags.Env {
		name, value, given := strings.Cut(entry, "=")
		if !given {
			if value, given = os.LookupEnv(name); !given {
				return nil, nil, usage("variable %s is not set here", name)
			}
		}
		if !sandbox.ValidEnvName(name) {
			return nil, nil, usage("invalid variable name %q", name)
		}
		req.Env[name] = value
	}
	for _, line := range flags.SameOutput {
		command := strings.Fields(line)
		if len(command) == 0 || command[0][0] == '-' {
			return nil, nil, usage("invalid --same-output %q: expected a command", line)
		}
		out, err := exec.CommandContext(ctx, command[0], command[1:]...).Output()
		if err != nil {
			return nil, nil, usage("`%s` fails here: %v", line, err)
		}
		req.SameOutput = append(req.SameOutput, sandbox.Output{Command: command, Output: strings.TrimSpace(string(out))})
	}

	dir, err := os.Getwd()
	if err == nil {
		dir, err = filepath.EvalSymlinks(dir)
	}
	if err != nil {
		return nil, nil, err
	}
	maxBytes, err := parseMaxBytes(flags)
	if err != nil {
		return nil, nil, err
	}
	s, err := worktree.Take(ctx, dir, maxBytes)
	if err != nil {
		return nil, nil, err
	}
	req.Path = s.Source
	if req.Dir, err = filepath.Rel(s.Source, dir); err == nil && !s.HasDir(req.Dir) {
		err = usage("%s has no files that belong to the snapshot", dir)
	}
	if err == nil && !flags.NoCache {
		req.Project, err = worktree.Project(ctx, s.Source)
	}
	if err != nil {
		s.Close()
		return nil, nil, err
	}
	return s, req, nil
}

// runPlace is where a run keeps its files.
type runPlace struct {
	policy *sandbox.Policy
	mgr    *session.Manager
	upload *session.Upload
	cache  *session.OpenedCache
	used   *runCache
}

// open prepares the directories of a run, unless the disk is too full for one.
func (req *runRequest) open(ctx context.Context, flags parsedFlags) (_ *runPlace, err error) {
	p := &runPlace{}
	if p.policy, err = sandbox.LoadPolicy(flags.Policy); err != nil {
		return nil, err
	}
	if p.mgr, err = openManager(flags.StateDir); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	// Caches make room for the run.
	limits := p.policy.Cache.WithDefaults()
	if _, err := p.mgr.GCCaches(ctx, limits); err != nil {
		return nil, err
	}
	if err := p.mgr.RequireFreeSpace(limits.MinFreePercent); err != nil {
		return nil, err
	}
	if req.Project != "" {
		path := req.Env["PATH"]
		if path == "" {
			path = os.Getenv("PATH")
		}
		key := session.CacheKey{Owner: flags.Owner, Project: req.Project, Toolchain: toolchain(path)}
		if p.cache, err = p.mgr.OpenCache(ctx, key); err != nil {
			return nil, err
		}
		p.used = &runCache{CacheKey: p.cache.Key, Reused: p.cache.Reused}
	}
	p.upload, err = p.mgr.NewUpload(ctx)
	return p, err
}

// close removes everything but the cache.
func (p *runPlace) close() {
	if p.upload != nil {
		p.upload.Release()
	}
	if p.cache != nil {
		p.cache.Close()
		// Also after an interrupted run. What fails here is done by the next one.
		_, _ = p.mgr.GCCaches(context.Background(), p.policy.Cache.WithDefaults())
	}
	_ = p.mgr.CloseStore()
}

func (p *runPlace) tree() string { return filepath.Join(p.upload.Dir, "tree") }

// execute runs the request on the files in the tree.
func (req *runRequest) execute(ctx context.Context, p *runPlace, stdout, stderr io.Writer) (*commandRun, error) {
	run := sandbox.Run{
		Command: req.Command, Path: req.Path, Dir: req.Dir, Env: req.Env, SameOutput: req.SameOutput,
		Tree: p.tree(), Scratch: filepath.Join(p.upload.Dir, "tmp"), ToolDirs: p.policy.ToolDirs,
	}
	if p.cache != nil {
		run.Cache = p.cache.Dir
	}
	if err := os.Mkdir(run.Scratch, 0o700); err != nil {
		return nil, err
	}
	res, err := run.Execute(ctx, stdout, stderr)
	if err != nil {
		return nil, err
	}
	return &commandRun{RunResult: *res, Cache: p.used}, nil
}

// cachedTools fill caches with what depends on their version.
var cachedTools = []string{"go", "gcc", "cc", "c++", "clang", "rustc", "cargo", "node", "npm", "pnpm", "yarn", "bun", "python3", "java"}

// toolchain identifies the system and the tools in path without running them. An
// update gives a tool another place, size or time.
func toolchain(path string) string {
	h := sha256.New()
	release, _ := os.ReadFile("/etc/os-release")
	fmt.Fprintf(h, "%s %q\n", runtime.GOARCH, release)
	for _, name := range cachedTools {
		for _, dir := range filepath.SplitList(path) {
			file, err := filepath.EvalSymlinks(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			if info, err := os.Stat(file); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
				fmt.Fprintf(h, "%s %q %d %d\n", name, file, info.Size(), info.ModTime().UnixNano())
				break
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// runHere runs a command on this machine.
func runHere(ctx context.Context, flags parsedFlags, reqID string, streams IO) int {
	stdout, stderr := runOutput(flags, streams)
	run, err := func() (*commandRun, error) {
		s, req, err := prepareRun(ctx, flags)
		if err != nil {
			return nil, err
		}
		defer s.Close()
		place, err := req.open(ctx, flags)
		if err != nil {
			return nil, err
		}
		defer place.close()
		if err := s.Copy(ctx, place.tree()); err != nil {
			return nil, err
		}
		res, err := req.execute(ctx, place, stdout, stderr)
		if err != nil {
			return nil, err
		}
		return req.describe(res, s), nil
	}()
	return finishRun(flags, streams, jsonEnvelope{RequestID: reqID, Run: run}, err)
}

// run runs a command on the host.
func (c hostClient) run(ctx context.Context) int {
	stdout, stderr := runOutput(c.flags, c.streams)
	env := jsonEnvelope{RequestID: c.reqID, Host: c.host}
	run, err := func() (*commandRun, error) {
		if err := remote.ValidateHost(c.host); err != nil {
			return nil, err
		}
		s, req, err := prepareRun(ctx, c.flags)
		if err != nil {
			return nil, err
		}
		defer s.Close()
		header, err := json.Marshal(req)
		if err != nil {
			return nil, err
		}
		var answer jsonEnvelope
		call := remote.Call{
			Host: c.host,
			Args: hostArgs("run", parsedFlags{StateDir: c.flags.StateDir, Policy: c.flags.Policy, Owner: c.flags.Owner, Digest: s.SHA256}, c.reqID, false),
			Send: func(w io.Writer) error {
				if _, err := w.Write(append(header, '\n')); err != nil {
					return err
				}
				if err := remote.Pack(ctx, w, s.Items()); err != nil {
					return fmt.Errorf("%w: send files: %w", worktree.ErrChanged, err)
				}
				return nil
			},
			Receive: func(r io.Reader) error {
				data, err := remote.Demux(r, stdout, stderr)
				if err != nil {
					return err
				}
				if err := json.Unmarshal(data, &answer); err != nil || answer.Error == nil && answer.Run == nil {
					return fmt.Errorf("%w: unexpected answer from %s", remote.ErrUnavailable, c.host)
				}
				return nil
			},
		}
		if err := call.Run(ctx); err != nil {
			return nil, err
		}
		if answer.Error != nil {
			return nil, &hostError{*answer.Error}
		}
		return req.describe(answer.Run, s), nil
	}()
	env.Run = run
	return finishRun(c.flags, c.streams, env, err)
}

func (req *runRequest) describe(res *commandRun, s *worktree.Snapshot) *commandRun {
	return &commandRun{
		Command: req.Command, Dir: filepath.Join(req.Path, req.Dir), RunResult: res.RunResult, Cache: res.Cache, SameOutput: req.SameOutput,
		Snapshot: &runSource{Source: s.Source, Head: s.Head, Branch: s.Branch, SHA256: s.SHA256, Files: s.Files, Bytes: s.Bytes},
	}
}

// runOutput keeps stdout free for the envelope with --json.
func runOutput(flags parsedFlags, streams IO) (stdout, stderr io.Writer) {
	if flags.JSON {
		return streams.Err, streams.Err
	}
	return streams.Out, streams.Err
}

func finishRun(flags parsedFlags, streams IO, env jsonEnvelope, err error) int {
	env.Command = "run"
	if err != nil {
		env.Error = &jsonError{Code: errorCode(err), Message: err.Error()}
		var failed *hostError
		if errors.As(err, &failed) {
			env.Error = &failed.jsonError
		}
		writeFailure(streams, flags.JSON, env)
		return exitRunFailed
	}
	env.OK = true
	if flags.JSON {
		writeJSON(streams.Out, env)
	}
	return env.Run.ExitCode
}

// serveRun answers run on the host. A run belongs to its connection: it stops
// when the caller cancels or is gone.
func serveRun(ctx context.Context, flags parsedFlags, reqID string, streams IO) int {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	mux := remote.NewMux(streams.Out)
	run, err := func() (*commandRun, error) {
		// Receive reads through the same buffer, so that nothing after the files
		// gets lost in another one.
		in := bufio.NewReaderSize(streams.In, worktree.ReceiveBuffer)
		header, err := in.ReadBytes('\n')
		if err != nil {
			return nil, fmt.Errorf("receive request: %w", err)
		}
		var req runRequest
		if err := json.Unmarshal(header, &req); err != nil {
			return nil, fmt.Errorf("%w: request: %v", session.ErrInvalidOption, err)
		}
		place, err := req.open(ctx, flags)
		if err != nil {
			return nil, err
		}
		defer place.close()
		if _, err := worktree.Receive(ctx, in, place.tree(), flags.Digest); err != nil {
			return nil, err
		}
		go func() {
			_, _ = in.ReadByte() // remote.CancelByte or the end of the connection
			cancel()
		}()
		return req.execute(ctx, place, mux.Stream(remote.StreamStdout), mux.Stream(remote.StreamStderr))
	}()
	// The caller knows everything else about the run.
	env := jsonEnvelope{OK: err == nil, RequestID: reqID, Command: "run"}
	if err == nil {
		env.Run = run
	} else {
		env.Error = &jsonError{Code: errorCode(err), Message: err.Error()}
	}
	var answer bytes.Buffer
	writeJSON(&answer, env)
	if _, err := mux.Stream(remote.StreamAnswer).Write(answer.Bytes()); err != nil {
		return 1
	}
	return 0
}
