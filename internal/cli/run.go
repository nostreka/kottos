package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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
	SameOutput []sandbox.Output `json:"same_output,omitempty"`
	Snapshot   *runSource       `json:"snapshot,omitempty"`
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
}

// prepareRun takes the snapshot of a run. The caller has to close it.
func prepareRun(ctx context.Context, flags parsedFlags) (*worktree.Snapshot, *runRequest, error) {
	usage := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{session.ErrInvalidOption}, args...)...)
	}
	if len(flags.Args) == 0 || flags.Args[0] == "" || flags.Args[0][0] == '-' {
		return nil, nil, usage("usage: kottos run [--env <name>[=<value>]]... [--same-output <command>]... [--max-bytes <n>] [--policy <file>] [--state-dir <dir>] [--host <destination>] [--json] [--] <command> [<argument>...]")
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
	if err != nil {
		s.Close()
		return nil, nil, err
	}
	return s, req, nil
}

// execute runs the request in an upload directory that holds the tree.
func (req *runRequest) execute(ctx context.Context, upload *session.Upload, policy *sandbox.Policy, stdout, stderr io.Writer) (*sandbox.RunResult, error) {
	run := sandbox.Run{
		Command: req.Command, Path: req.Path, Dir: req.Dir, Env: req.Env, SameOutput: req.SameOutput,
		Tree: runTree(upload), Scratch: filepath.Join(upload.Dir, "tmp"), ToolDirs: policy.ToolDirs,
	}
	if err := os.Mkdir(run.Scratch, 0o700); err != nil {
		return nil, err
	}
	return run.Execute(ctx, stdout, stderr)
}

func runTree(upload *session.Upload) string { return filepath.Join(upload.Dir, "tree") }

// openRun prepares a directory that is removed by release.
func openRun(ctx context.Context, flags parsedFlags) (policy *sandbox.Policy, upload *session.Upload, release func(), err error) {
	if policy, err = sandbox.LoadPolicy(flags.Policy); err != nil {
		return nil, nil, nil, err
	}
	mgr, err := openManager(flags.StateDir)
	if err != nil {
		return nil, nil, nil, err
	}
	if upload, err = mgr.NewUpload(ctx); err != nil {
		_ = mgr.CloseStore()
		return nil, nil, nil, err
	}
	return policy, upload, func() {
		upload.Release()
		_ = mgr.CloseStore()
	}, nil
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
		policy, upload, release, err := openRun(ctx, flags)
		if err != nil {
			return nil, err
		}
		defer release()
		if err := s.Copy(ctx, runTree(upload)); err != nil {
			return nil, err
		}
		res, err := req.execute(ctx, upload, policy, stdout, stderr)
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
			Args: hostArgs("run", parsedFlags{StateDir: c.flags.StateDir, Policy: c.flags.Policy, Digest: s.SHA256}, c.reqID, false),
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
		return req.describe(&answer.Run.RunResult, s), nil
	}()
	env.Run = run
	return finishRun(c.flags, c.streams, env, err)
}

func (req *runRequest) describe(res *sandbox.RunResult, s *worktree.Snapshot) *commandRun {
	return &commandRun{
		Command: req.Command, Dir: filepath.Join(req.Path, req.Dir), RunResult: *res, SameOutput: req.SameOutput,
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
	res, err := func() (*sandbox.RunResult, error) {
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
		policy, upload, release, err := openRun(ctx, flags)
		if err != nil {
			return nil, err
		}
		defer release()
		if _, err := worktree.Receive(ctx, in, runTree(upload), flags.Digest); err != nil {
			return nil, err
		}
		go func() {
			_, _ = in.ReadByte() // remote.CancelByte or the end of the connection
			cancel()
		}()
		return req.execute(ctx, upload, policy, mux.Stream(remote.StreamStdout), mux.Stream(remote.StreamStderr))
	}()
	// The caller knows everything else about the run.
	env := jsonEnvelope{OK: err == nil, RequestID: reqID, Command: "run"}
	if err == nil {
		env.Run = &commandRun{RunResult: *res}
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
