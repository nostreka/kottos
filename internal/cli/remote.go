package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nostreka/kottos/internal/profile"
	"github.com/nostreka/kottos/internal/remote"
	"github.com/nostreka/kottos/internal/sandbox"
	"github.com/nostreka/kottos/internal/session"
	"github.com/nostreka/kottos/internal/worktree"
)

// hostEnv names the host when --host is not given.
const hostEnv = "KOTTOS_HOST"

const (
	tunnelUp   = "up"
	tunnelDown = "down"
)

// localPaths returns the arguments of a command that name files on the machine
// of the caller. Both sides use it: one sends the files, the other finds them.
func localPaths(cmd string, flags *parsedFlags) []*string {
	var paths []*string
	switch {
	case cmd == "open" && flags.Overlay != "":
		paths = append(paths, &flags.Overlay)
	case cmd == "close":
		for i := range flags.Artifacts {
			paths = append(paths, &flags.Artifacts[i])
		}
		for i := range flags.Screenshots {
			paths = append(paths, &flags.Screenshots[i])
		}
	case cmd == "evidence" && len(flags.Args) > 2 && flags.Args[0] == "add":
		for i := range flags.Args[2:] {
			paths = append(paths, &flags.Args[2+i])
		}
	case cmd == "image" && len(flags.Args) == 2 && flags.Args[0] == "add":
		paths = append(paths, &flags.Args[1])
	}
	return paths
}

func isExport(cmd string, flags parsedFlags) bool {
	return cmd == "evidence" && len(flags.Args) > 0 && flags.Args[0] == "export"
}

// hostClient runs one command on a host.
type hostClient struct {
	host    string
	cmd     string
	flags   parsedFlags
	reqID   string
	streams IO
	// items are sent besides the files that the arguments name.
	items []remote.Item
}

func runOnHost(ctx context.Context, host, cmd string, flags parsedFlags, reqID string, streams IO) int {
	c := hostClient{host: host, cmd: cmd, flags: flags, reqID: reqID, streams: streams}
	if cmd == "run" {
		return c.run(ctx)
	}
	var env jsonEnvelope
	var err error
	if err = remote.ValidateHost(host); err == nil {
		switch {
		case cmd == "open":
			env, err = c.open(ctx)
		case cmd == "connect":
			env, err = c.connect(ctx)
		case cmd == "snapshot":
			env, err = c.snapshot(ctx)
		case isExport(cmd, flags):
			env, err = c.export(ctx)
		default:
			env, err = c.call(ctx, cmd, flags, nil)
			if err == nil && cmd == "close" {
				err = c.closeTunnel(ctx, env)
			}
		}
	}
	if err != nil {
		env.OK = false
		var failed *hostError
		if errors.As(err, &failed) {
			env.Error = &failed.jsonError
		} else {
			env.Error = &jsonError{Code: errorCode(err), Message: err.Error()}
		}
	}
	env.RequestID, env.Command, env.Host = reqID, cmd, host
	if !env.OK {
		return writeFailure(streams, flags.JSON, env)
	}
	return writeResult(streams, flags.JSON, env)
}

// hostError is an error that kottos on the host reported.
type hostError struct{ jsonError }

func (e *hostError) Error() string { return e.Message }

// call sends one command with its files and returns the answer. When receive is
// set, it reads what follows the answer.
func (c hostClient) call(ctx context.Context, cmd string, flags parsedFlags, receive func(io.Reader) error) (jsonEnvelope, error) {
	var env jsonEnvelope
	flags.Args = slices.Clone(flags.Args)
	flags.Artifacts = slices.Clone(flags.Artifacts)
	flags.Screenshots = slices.Clone(flags.Screenshots)
	items, err := prepareFiles(cmd, &flags)
	if err != nil {
		return env, err
	}
	items = append(items, c.items...)
	call := remote.Call{Host: c.host, Args: hostArgs(cmd, flags, c.reqID, len(items) > 0)}
	if len(items) > 0 {
		call.Send = func(w io.Writer) error {
			if err := remote.Pack(ctx, w, items); err != nil {
				return fmt.Errorf("%w: send files: %w", invalidFile(cmd), err)
			}
			return nil
		}
	}
	call.Receive = func(r io.Reader) error {
		dec := json.NewDecoder(r)
		if err := dec.Decode(&env); err != nil {
			return fmt.Errorf("%w: unexpected answer from %s: %v", remote.ErrUnavailable, c.host, err)
		}
		if !env.OK && env.Error != nil {
			return nil
		}
		if !env.OK || !complete(cmd, env) {
			return fmt.Errorf("%w: incomplete answer from %s", remote.ErrUnavailable, c.host)
		}
		if receive == nil {
			return nil
		}
		rest := io.MultiReader(dec.Buffered(), r)
		if _, err := io.ReadFull(rest, make([]byte, 1)); err != nil { // The line ends.
			return err
		}
		return receive(rest)
	}
	if err := call.Run(ctx); err != nil {
		return jsonEnvelope{}, err
	}
	if env.Error != nil {
		return jsonEnvelope{}, &hostError{*env.Error}
	}

	mark := func(s *session.Session) {
		s.Host = c.host
		if s.State == session.StateRunning {
			s.Tunnel = tunnelDown
			if tunnels, err := localTunnels(); err == nil && tunnels.Alive(s.ID) {
				s.Tunnel = tunnelUp
			}
		}
	}
	if env.Session != nil {
		mark(env.Session)
	}
	if env.Sessions != nil {
		for i := range *env.Sessions {
			mark(&(*env.Sessions)[i])
		}
	}
	return env, nil
}

// complete reports whether a successful answer has what its command returns.
func complete(cmd string, env jsonEnvelope) bool {
	switch cmd {
	case "open", "close":
		return env.Session != nil
	case "status":
		return env.Sessions != nil
	case "version":
		return env.Build != nil
	case "snapshot":
		return env.Snapshot != nil
	case "evidence":
		return env.Evidence != nil || env.Logs != nil || env.Export != nil || env.Artifacts != nil
	}
	return true
}

func invalidFile(cmd string) error {
	switch cmd {
	case "open":
		return session.ErrInvalidOverlay
	case "image":
		return session.ErrInvalidImage
	case "snapshot":
		return worktree.ErrChanged
	}
	return session.ErrInvalidArtifact
}

// prepareFiles checks the local files of a command and replaces their paths in
// flags with the names they get in the archive.
func prepareFiles(cmd string, flags *parsedFlags) ([]remote.Item, error) {
	var items []remote.Item
	for i, path := range localPaths(cmd, flags) {
		abs, err := filepath.Abs(*path)
		if err != nil {
			return nil, err
		}
		info, err := os.Stat(abs)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", invalidFile(cmd), err)
		}
		switch {
		case info.IsDir() && (cmd == "open" || cmd == "image"):
			if cmd == "image" {
				if _, err := profile.LoadFile(filepath.Join(abs, profile.DefaultFilename)); err != nil {
					return nil, err
				}
			}
			// Never send all of somebody's home directory by mistake.
			if err := sandbox.CheckShared(abs); err != nil {
				return nil, err
			}
		case !info.Mode().IsRegular() || cmd == "image":
			return nil, fmt.Errorf("%w: %s has the wrong file type", invalidFile(cmd), *path)
		}
		// A repeated open must name the same overlay, so the name tells where
		// it comes from.
		origin := sha256.Sum256([]byte(abs))
		name := filepath.Join(fmt.Sprintf("%d-%s", i, hex.EncodeToString(origin[:8])), filepath.Base(abs))
		items = append(items, remote.Item{Name: name, Path: abs, SkipSpecial: cmd == "open"})
		*path = name
	}
	return items, nil
}

// hostArgs rebuilds the command line for the host. --state-dir and --policy
// name files there.
func hostArgs(cmd string, flags parsedFlags, reqID string, files bool) []string {
	args := []string{cmd, "--json", "--request-id", reqID}
	if files {
		args = append(args, "--files")
	}
	if flags.All {
		args = append(args, "--all")
	}
	add := func(name string, values ...string) {
		for _, v := range values {
			if v != "" {
				args = append(args, name, v)
			}
		}
	}
	add("--state-dir", flags.StateDir)
	add("--overlay", flags.Overlay)
	add("--policy", flags.Policy)
	add("--owner", flags.Owner)
	add("--ttl", flags.TTL)
	add("--evidence-ttl", flags.EvidenceTTL)
	add("--max-slots", flags.MaxSlots)
	add("--result", flags.Result)
	add("--summary", flags.Summary)
	add("--artifact", flags.Artifacts...)
	add("--screenshot", flags.Screenshots...)
	add("--kind", flags.Kind)
	add("--out", flags.Out)
	add("--require-protocol", flags.RequireProtocol)
	add("--max-bytes", flags.MaxBytes)
	add("--if-latest", flags.IfLatest)
	add("--port", flags.Port)
	add("--digest", flags.Digest)
	add("--offset", flags.Offset)
	if flags.Cancel {
		args = append(args, "--cancel")
	}
	return append(append(args, "--"), flags.Args...)
}

func localTunnels() (remote.Tunnels, error) {
	dir, err := session.DefaultStateDir()
	if err != nil {
		return remote.Tunnels{}, err
	}
	dir, err = filepath.Abs(dir)
	return remote.Tunnels{Dir: filepath.Join(dir, "tunnels")}, err
}

// open opens a session and forwards its port, so that the endpoint is the same
// on both machines.
func (c hostClient) open(ctx context.Context) (jsonEnvelope, error) {
	// Holding a free local port until the tunnel needs it, and asking the host
	// to use the same one, avoids most conflicts.
	flags := c.flags
	held, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return jsonEnvelope{}, err
	}
	defer held.Close()
	flags.Port = strconv.Itoa(held.Addr().(*net.TCPAddr).Port)

	env, err := c.call(ctx, "open", flags, nil)
	if err != nil {
		var failed *hostError
		if errors.As(err, &failed) && failed.Code == "profile_not_found" && len(flags.Args) == 1 {
			if _, statErr := os.Stat(flags.Args[0]); statErr == nil {
				failed.Message += fmt.Sprintf(" on %s. To run a local directory there, add it with `kottos image add` first", c.host)
			}
		}
		return env, err
	}
	_ = held.Close()
	err = c.openTunnel(ctx, &env, false)
	// Nobody could use a new environment that cannot be reached from here. After
	// a lost connection the same request finds it again.
	if err != nil && !env.Reused && !errors.Is(err, remote.ErrConnection) {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_, closeErr := c.call(cleanup, "close", parsedFlags{StateDir: flags.StateDir, Result: session.OutcomeCanceled, Args: []string{env.Session.ID}}, nil)
		if closeErr != nil {
			return env, fmt.Errorf("%w. Session %s still runs on %s, because closing it failed: %v", err, env.Session.ID, c.host, closeErr)
		}
		return jsonEnvelope{}, fmt.Errorf("%w. Session %s was closed again, use a new request ID", err, env.Session.ID)
	}
	return env, err
}

// connect replaces the tunnel of a running session. Unlike a repeated open it
// also replaces one whose connection has died unnoticed.
func (c hostClient) connect(ctx context.Context) (jsonEnvelope, error) {
	if len(c.flags.Args) != 1 {
		return jsonEnvelope{}, fmt.Errorf("%w: usage: kottos connect <session-id> --host <destination> [--state-dir <dir>] [--json]", session.ErrInvalidOption)
	}
	env, err := c.call(ctx, "status", parsedFlags{StateDir: c.flags.StateDir, Args: c.flags.Args}, nil)
	if err != nil {
		return env, err
	}
	env.Sessions = nil
	if env.Session == nil || env.Session.State != session.StateRunning {
		return env, fmt.Errorf("%w: %s is no longer running on %s", session.ErrSessionNotFound, c.flags.Args[0], c.host)
	}
	return env, c.openTunnel(ctx, &env, true)
}

func (c hostClient) openTunnel(ctx context.Context, env *jsonEnvelope, replace bool) error {
	tunnels, err := localTunnels()
	if err != nil {
		return err
	}
	s := env.Session
	s.Tunnel = tunnelDown
	wait := hostArgs("wait", parsedFlags{StateDir: c.flags.StateDir, Args: []string{s.ID}}, c.reqID, false)
	if err := tunnels.Open(ctx, c.host, s.ID, s.Port, wait, replace); err != nil {
		if errors.Is(err, remote.ErrConnection) {
			return fmt.Errorf("%w. Session %s runs on %s, repeat the command to reach it", err, s.ID, c.host)
		}
		return err
	}
	s.Tunnel = tunnelUp
	return nil
}

func (c hostClient) closeTunnel(ctx context.Context, env jsonEnvelope) error {
	tunnels, err := localTunnels()
	if err != nil {
		return err
	}
	return tunnels.Close(ctx, env.Session.ID)
}

// export writes the evidence bundle to a path on this machine.
func (c hostClient) export(ctx context.Context) (jsonEnvelope, error) {
	flags := c.flags
	out := strings.TrimSpace(flags.Out)
	if out == "" {
		// The host answers with the usage.
		return c.call(ctx, c.cmd, flags, nil)
	}
	out, err := filepath.Abs(out)
	if err != nil {
		return jsonEnvelope{}, err
	}
	parent := filepath.Dir(out)
	archive := session.IsArchivePath(out)
	flags.Out = "bundle"
	if archive {
		flags.Out = "bundle.tar.gz"
	} else if entries, err := os.ReadDir(out); err == nil && len(entries) > 0 {
		return jsonEnvelope{}, fmt.Errorf("%w: export directory %s is not empty", session.ErrInvalidOption, out)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return jsonEnvelope{}, fmt.Errorf("%w: export path: %v", session.ErrInvalidOption, err)
	}

	env, err := c.call(ctx, c.cmd, flags, func(r io.Reader) error {
		if err := os.MkdirAll(parent, 0o755); err != nil {
			return err
		}
		// An interrupted transfer must not look like a complete bundle.
		tmp, err := os.MkdirTemp(parent, ".kottos-export-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		if err := remote.Unpack(ctx, r, tmp, false); err != nil {
			return fmt.Errorf("receive evidence: %w", err)
		}
		if archive {
			return os.Rename(filepath.Join(tmp, flags.Out), out)
		}
		if err := os.Mkdir(out, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		bundle := filepath.Join(tmp, flags.Out)
		entries, err := os.ReadDir(bundle)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := os.Rename(filepath.Join(bundle, e.Name()), filepath.Join(out, e.Name())); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil && env.Export != nil {
		env.Export.OutputPath = out
	}
	return env, err
}

// serveHost answers a kottos on another machine. The answer is a greeting, the
// JSON envelope and, for an export, a tar stream.
func serveHost(ctx context.Context, flags parsedFlags, reqID string, streams IO) int {
	// A lost connection makes writing fail instead of killing this process, so
	// that it still cleans up. Unlike an ignored signal this is not inherited.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	fmt.Fprintln(streams.Out, remote.Greeting())
	if len(flags.Args) < 2 || flags.Args[0] != strconv.Itoa(remote.Version) {
		// The caller compares the version in the greeting.
		return 1
	}
	cmd := flags.Args[1]
	flags.Args = flags.Args[2:]
	flags.JSON = true
	fail := func(err error) int {
		return writeError(streams, true, cmd, reqID, errorCode(err), err)
	}
	if cmd == "wait" {
		if err := waitForEnd(ctx, flags, streams.Out); err != nil {
			return fail(err)
		}
		return 0
	}

	if cmd == "run" {
		return serveRun(ctx, flags, reqID, streams)
	}
	if cmd == "snapshot" {
		path, err := worktree.Receive(ctx, streams.In, flags.Out, flags.Digest)
		if err != nil {
			return fail(err)
		}
		return writeResult(streams, true, jsonEnvelope{OK: true, RequestID: reqID, Command: cmd, Snapshot: &worktree.Snapshot{Path: path}})
	}

	paths := localPaths(cmd, &flags)
	export := isExport(cmd, flags) && flags.Out != ""
	if flags.Files || export {
		mgr, err := openManager(flags.StateDir)
		if err != nil {
			return writeError(streams, true, cmd, reqID, "state_error", err)
		}
		defer mgr.CloseStore()
		upload, err := mgr.NewUpload(ctx)
		if err != nil {
			return fail(err)
		}
		defer upload.Release()
		if flags.Files {
			if err := remote.Unpack(ctx, streams.In, upload.Dir, true); err != nil {
				return fail(fmt.Errorf("receive files: %w", err))
			}
		}
		if export {
			paths = append(paths, &flags.Out)
		}
		for _, path := range paths {
			if !filepath.IsLocal(*path) {
				return fail(fmt.Errorf("%w: %q", remote.ErrUnsafeArchive, *path))
			}
			*path = filepath.Join(upload.Dir, *path)
		}
	} else if len(paths) > 0 {
		return fail(fmt.Errorf("%w: files are missing", session.ErrInvalidOption))
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		b := make([]byte, 1)
		if n, _ := streams.In.Read(b); n == 1 && b[0] == remote.CancelByte {
			cancel()
		}
	}()
	code := runCommand(ctx, cmd, flags, reqID, streams)
	if code == 0 && export {
		item := remote.Item{Name: filepath.Base(flags.Out), Path: flags.Out}
		if err := remote.Pack(ctx, streams.Out, []remote.Item{item}); err != nil {
			return 1
		}
	}
	return code
}

// waitForEnd returns when a session has ended or the caller is gone. ssh keeps a
// tunnel open as long as this runs.
func waitForEnd(ctx context.Context, flags parsedFlags, out io.Writer) error {
	if len(flags.Args) != 1 {
		return fmt.Errorf("%w: expected a session", session.ErrInvalidOption)
	}
	mgr, err := openManager(flags.StateDir)
	if err != nil {
		return err
	}
	defer mgr.CloseStore()
	for ready := false; ; ready = true {
		s, err := mgr.Get(flags.Args[0])
		if errors.Is(err, session.ErrSessionNotFound) || err != nil && !ready {
			return err
		}
		if err == nil && s.State != session.StateRunning {
			return nil
		}
		if !ready {
			if _, err := fmt.Fprintln(out, remote.TunnelReady); err != nil {
				return nil
			}
		}
		if ctx.Err() != nil || remote.WaitClosed(out, 2*time.Second) {
			return nil
		}
	}
}
