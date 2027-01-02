package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nostreka/kottos/internal/remote"
	"github.com/nostreka/kottos/internal/sandbox"
	"github.com/nostreka/kottos/internal/session"
	"github.com/nostreka/kottos/internal/worktree"
)

// exitRunFailed tells a failure of kottos from one of the command, like env,
// timeout and docker do.
const exitRunFailed = 125

const (
	// defaultRunTimeout ends commands whose caller never comes back.
	defaultRunTimeout = time.Hour
	// reconnectFor is how long a caller tries to find the host again.
	reconnectFor = 5 * time.Minute
)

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
	Timeout    time.Duration     `json:"timeout"`
	Source     runSource         `json:"source"`
	// Project names the cache to use. It is empty with --no-cache.
	Project string `json:"project,omitempty"`
}

// fingerprint tells whether a repeated request ID means the same command on the
// same files.
func (req *runRequest) fingerprint() (string, error) {
	data, err := json.Marshal([]any{req.Command, req.Path, req.Dir, req.Env, req.SameOutput, req.Source.SHA256})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), err
}

// prepareRun takes the snapshot of a run. The caller has to close it.
func prepareRun(ctx context.Context, flags parsedFlags) (*worktree.Snapshot, *runRequest, error) {
	usage := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{session.ErrInvalidOption}, args...)...)
	}
	if len(flags.Args) == 0 || flags.Args[0] == "" || flags.Args[0][0] == '-' {
		return nil, nil, usage("usage: kottos run [--env <name>[=<value>]]... [--same-output <command>]... [--timeout <duration>] [--no-cache] [--owner <name>] [--max-bytes <n>] [--policy <file>] [--request-id <id>] [--state-dir <dir>] [--host <destination>] [--json] [--] <command> [<argument>...]")
	}
	req := &runRequest{Command: flags.Args, Env: map[string]string{}, Timeout: defaultRunTimeout}
	if flags.Timeout != "" {
		timeout, err := time.ParseDuration(flags.Timeout)
		if err != nil || timeout < time.Second {
			return nil, nil, usage("invalid --timeout %q: expected duration >= 1s (e.g. 30m, 2h)", flags.Timeout)
		}
		req.Timeout = timeout
	}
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
	req.Source = runSource{Source: s.Source, Head: s.Head, Branch: s.Branch, SHA256: s.SHA256, Files: s.Files, Bytes: s.Bytes}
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
	mgr      *session.Manager
	upload   *session.Upload
	toolDirs []string
	limits   sandbox.CacheLimits
	run      sandbox.RunLimits
	// slot is nil when the number of runs has no limit.
	slot *os.File
	// cache is nil for a run without one. used describes it.
	cache *session.OpenedCache
	used  *runCache
}

// openPlace creates the directory for the files of a run.
func openPlace(ctx context.Context, flags parsedFlags) (*runPlace, error) {
	policy, err := sandbox.LoadPolicy(flags.Policy)
	if err != nil {
		return nil, err
	}
	mgr, err := openManager(flags.StateDir)
	if err != nil {
		return nil, err
	}
	p := &runPlace{mgr: mgr, toolDirs: policy.ToolDirs, limits: policy.Cache.WithDefaults(), run: policy.Run}
	if p.upload, err = mgr.NewUpload(ctx); err != nil {
		_ = mgr.CloseStore()
		return nil, err
	}
	return p, nil
}

// openSlot takes the place of a run when their number is limited. Everything
// that costs time comes after it.
func (p *runPlace) openSlot(ctx context.Context, requestID string) (err error) {
	if p.run.MaxConcurrent > 0 {
		p.slot, err = p.mgr.AcquireRunSlot(ctx, requestID, p.run.MaxConcurrent)
	}
	return err
}

// openCache makes room on the disk and opens the cache of the request. It fails
// when the disk is too full for a run.
func (p *runPlace) openCache(ctx context.Context, req *runRequest, owner string) error {
	if _, err := p.mgr.GCCaches(ctx, p.limits); err != nil {
		return err
	}
	if err := p.mgr.RequireFreeSpace(p.limits.MinFreePercent); err != nil {
		return err
	}
	if req.Project == "" {
		return nil
	}
	path := req.Env["PATH"]
	if path == "" {
		path = os.Getenv("PATH")
	}
	cache, err := p.mgr.OpenCache(ctx, session.CacheKey{Owner: owner, Project: req.Project, Toolchain: toolchain(path)})
	if err != nil {
		return err
	}
	p.cache, p.used = cache, &runCache{CacheKey: cache.Key, Reused: cache.Reused}
	return nil
}

// release gives up the files, the cache and the place, unless another process has
// inherited their locks.
func (p *runPlace) release() {
	p.upload.Release()
	if p.cache != nil {
		p.cache.Close()
	}
	p.closeSlot()
	_ = p.mgr.CloseStore()
}

func (p *runPlace) closeSlot() {
	if p.slot != nil {
		_ = p.slot.Close()
	}
}

// finish is release after the command has ended. It keeps the caches within
// their limits.
func (p *runPlace) finish() {
	p.upload.Release()
	if p.cache != nil {
		p.cache.Close()
		// Also after an interrupted run. What fails here is done by the next one.
		_, _ = p.mgr.GCCaches(context.Background(), p.limits)
	}
	p.closeSlot()
	_ = p.mgr.CloseStore()
}

func (p *runPlace) tree() string { return filepath.Join(p.upload.Dir, "tree") }

// execute runs the request on the files in the tree.
func (req *runRequest) execute(ctx context.Context, p *runPlace, stdout, stderr io.Writer) (*commandRun, error) {
	run := sandbox.Run{
		Command: req.Command, Path: req.Path, Dir: req.Dir, Env: req.Env, SameOutput: req.SameOutput,
		Tree: p.tree(), Scratch: filepath.Join(p.upload.Dir, "tmp"), ToolDirs: p.toolDirs,
		Resources: p.run.Resources,
	}
	if p.cache != nil {
		run.Cache = p.cache.Dir
	}
	if err := os.Mkdir(run.Scratch, 0o700); err != nil {
		return nil, err
	}
	timeout := req.Timeout
	if limit := time.Duration(p.run.MaxTimeoutSeconds) * time.Second; limit > 0 {
		timeout = min(timeout, limit)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := run.Execute(ctx, stdout, stderr)
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, fmt.Errorf("%w of %s", sandbox.ErrRunTimeout, timeout)
	}
	if err != nil {
		return nil, err
	}
	return &commandRun{
		Command: req.Command, Dir: filepath.Join(req.Path, req.Dir), RunResult: *res, Cache: p.used, SameOutput: req.SameOutput, Snapshot: &req.Source,
	}, nil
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
		if flags.Cancel {
			return nil, fmt.Errorf("%w: --cancel needs --host or %s", session.ErrInvalidOption, hostEnv)
		}
		s, req, err := prepareRun(ctx, flags)
		if err != nil {
			return nil, err
		}
		defer s.Close()
		place, err := openPlace(ctx, flags)
		if err != nil {
			return nil, err
		}
		defer place.finish()
		if err := place.openSlot(ctx, reqID); err != nil {
			return nil, err
		}
		if err := place.openCache(ctx, req, flags.Owner); err != nil {
			return nil, err
		}
		if err := s.Copy(ctx, place.tree()); err != nil {
			return nil, err
		}
		return req.execute(ctx, place, stdout, stderr)
	}()
	return finishRun(flags, streams, jsonEnvelope{RequestID: reqID, Run: run}, err)
}

// run runs a command on the host, where it does not depend on the connection.
func (c hostClient) run(ctx context.Context) int {
	run, err := c.remoteRun(ctx)
	return finishRun(c.flags, c.streams, jsonEnvelope{RequestID: c.reqID, Host: c.host, Run: run}, err)
}

func (c hostClient) remoteRun(ctx context.Context) (*commandRun, error) {
	if err := remote.ValidateHost(c.host); err != nil {
		return nil, err
	}
	r := newRemoteRun(ctx, c)
	defer r.stop()
	ctx = r.ctx

	var env *jsonEnvelope
	var err error
	begin := func() (*jsonEnvelope, error) { return r.follow(ctx, c.flags.Cancel) }
	// Without a command, the request ID names one that has already started.
	if len(c.flags.Args) > 0 || c.flags.RequestID == "" {
		if c.flags.Cancel {
			return nil, fmt.Errorf("%w: --cancel takes a --request-id and no command", session.ErrInvalidOption)
		}
		s, req, err := prepareRun(ctx, c.flags)
		if err != nil {
			return nil, err
		}
		defer s.Close()
		if err := checkSend(ctx, c.host, s, req); err != nil {
			return nil, err
		}
		header, err := json.Marshal(req)
		if err != nil {
			return nil, err
		}
		begin = func() (*jsonEnvelope, error) { return r.start(ctx, append(header, '\n'), s) }
	}

	env, err = begin()
	lost := time.Now()
	for wait := time.Second; r.reached && errors.Is(err, remote.ErrConnection) && ctx.Err() == nil && time.Since(lost) < reconnectFor; wait = min(2*wait, 10*time.Second) {
		if wait == time.Second {
			fmt.Fprintf(c.streams.Err, "kottos: lost the connection to %s, trying to continue\n", c.host)
		}
		select {
		case <-ctx.Done():
			continue
		case <-time.After(wait):
		}
		r.reached = false
		env, err = r.follow(ctx, c.flags.Cancel)
		if r.reached && errors.Is(err, remote.ErrConnection) {
			lost, wait = time.Now(), time.Second/2
		}
		// Nothing has started when the connection was lost before the host had all
		// files. If it has after all, this finds it instead of starting another.
		if err == nil && env.Error != nil && env.Error.Code == errorCode(session.ErrRunNotFound) && r.out.Offset == 0 {
			// Sending can take longer than reconnectFor, so its time does not count.
			sending := time.Now()
			env, err = begin()
			lost = lost.Add(time.Since(sending))
		}
		r.reached = true
	}

	resume := fmt.Sprintf("kottos run --host %s --request-id %s", c.host, c.reqID)
	if err != nil && ctx.Err() != nil && r.reached {
		// The request to stop may not have arrived.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if _, stopErr := r.follow(cleanup, true); stopErr != nil {
			return nil, fmt.Errorf("%w, but the command may still run on %s, because stopping it failed: %v. Stop it with: %s --cancel", ctx.Err(), c.host, stopErr, resume)
		}
		return nil, ctx.Err()
	}
	if r.reached && errors.Is(err, remote.ErrConnection) {
		return nil, fmt.Errorf("%w. The command may still run on %s. Get its output and result with: %s", err, c.host, resume)
	}
	if err != nil {
		return nil, err
	}
	if env.Error != nil {
		return nil, &hostError{*env.Error}
	}
	return env.Run, nil
}

// remoteRun follows one command on a host over one or more connections.
type remoteRun struct {
	hostClient
	ctx  context.Context
	stop context.CancelFunc
	out  remote.Demuxer
	// reached tells that the host has answered a connection.
	reached bool
}

func newRemoteRun(ctx context.Context, c hostClient) *remoteRun {
	// When nobody reads the output any more, as in `kottos run ... | head`, writing
	// has to fail instead of killing this process, so that it can stop the command.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	r := &remoteRun{hostClient: c}
	r.ctx, r.stop = context.WithCancel(ctx)
	stdout, stderr := runOutput(c.flags, c.streams)
	r.out = remote.Demuxer{Stdout: readerGone{stdout, r.stop}, Stderr: readerGone{stderr, r.stop}}
	return r
}

// readerGone calls stop when writing fails and drops the rest.
type readerGone struct {
	io.Writer
	stop func()
}

func (w readerGone) Write(p []byte) (int, error) {
	if _, err := w.Writer.Write(p); err != nil {
		w.stop()
	}
	return len(p), nil
}

// start sends the command with its files. The host starts it unless it already
// knows the request ID.
func (r *remoteRun) start(ctx context.Context, header []byte, s *worktree.Snapshot) (*jsonEnvelope, error) {
	flags := parsedFlags{StateDir: r.flags.StateDir, Policy: r.flags.Policy, Owner: r.flags.Owner, Digest: s.SHA256}
	return r.call(ctx, flags, func(w io.Writer) error {
		if _, err := w.Write(header); err != nil {
			return err
		}
		if err := remote.Pack(ctx, w, s.Items()); err != nil {
			return fmt.Errorf("%w: send files: %w", worktree.ErrChanged, err)
		}
		return nil
	})
}

// follow continues the output of a command that has started, or stops it.
func (r *remoteRun) follow(ctx context.Context, cancel bool) (*jsonEnvelope, error) {
	flags := parsedFlags{StateDir: r.flags.StateDir, Offset: strconv.FormatInt(r.out.Offset, 10), Cancel: cancel}
	return r.call(ctx, flags, nil)
}

func (r *remoteRun) call(ctx context.Context, flags parsedFlags, send func(io.Writer) error) (*jsonEnvelope, error) {
	var env jsonEnvelope
	call := remote.Call{
		Host: r.host, Args: hostArgs("run", flags, r.reqID, false), Send: send,
		Receive: func(in io.Reader) error {
			r.reached = true
			data, err := r.out.Receive(in)
			if err != nil {
				return err
			}
			if err := json.Unmarshal(data, &env); err != nil || env.Error == nil && env.Run == nil {
				return fmt.Errorf("%w: unexpected answer from %s", remote.ErrUnavailable, r.host)
			}
			return nil
		},
	}
	if err := call.Run(ctx); err != nil {
		return nil, err
	}
	return &env, nil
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
