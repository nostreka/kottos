package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nostreka/kottos/internal/buildinfo"
	"github.com/nostreka/kottos/internal/profile"
	"github.com/nostreka/kottos/internal/remote"
	"github.com/nostreka/kottos/internal/sandbox"
	"github.com/nostreka/kottos/internal/session"
	"github.com/nostreka/kottos/internal/worktree"
)

// Version is overridden at build time via ldflags when building releases.
var Version = "dev"

// IO groups standard streams for testability.
type IO struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer
}

type jsonError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type jsonEnvelope struct {
	OK            bool                    `json:"ok"`
	RequestID     string                  `json:"request_id,omitempty"`
	Command       string                  `json:"command,omitempty"`
	Host          string                  `json:"host,omitempty"`
	Version       string                  `json:"version,omitempty"`
	Build         *buildinfo.Info         `json:"build,omitempty"`
	Reused        bool                    `json:"reused,omitempty"`
	AlreadyClosed bool                    `json:"already_closed,omitempty"`
	Session       *session.Session        `json:"session,omitempty"`
	Sessions      *[]session.Session      `json:"sessions,omitempty"`
	Evidence      *session.EvidenceReport `json:"evidence,omitempty"`
	Logs          *string                 `json:"logs,omitempty"`
	Artifacts     []session.ArtifactInfo  `json:"artifacts,omitempty"`
	Export        *session.ExportResult   `json:"export,omitempty"`
	Image         *session.Image          `json:"image,omitempty"`
	Images        *[]session.Image        `json:"images,omitempty"`
	GC            *session.ImageGCResult  `json:"gc,omitempty"`
	Caches        *[]session.Cache        `json:"caches,omitempty"`
	CacheGC       *session.CacheGCResult  `json:"cache_gc,omitempty"`
	Snapshot      *worktree.Snapshot      `json:"snapshot,omitempty"`
	Run           *commandRun             `json:"run,omitempty"`
	Error         *jsonError              `json:"error,omitempty"`
}

type parsedFlags struct {
	JSON            bool
	RequestID       string
	StateDir        string
	Overlay         string
	Policy          string
	Owner           string
	TTL             string
	EvidenceTTL     string
	MaxSlots        string
	Result          string
	Summary         string
	Artifacts       []string
	Screenshots     []string
	Kind            string
	Out             string
	MaxBytes        string
	IfLatest        string
	All             bool
	Help            bool
	RequireProtocol string
	Host            string
	Env             []string
	SameOutput      []string
	NoCache         bool
	Timeout         string
	Cancel          bool
	// Files, Port, Digest and Offset are set only by another kottos.
	Files  bool
	Port   string
	Digest string
	Offset string
	Args   []string
}

// Run executes the kottos CLI with OS signal handling and returns the process exit code.
func Run(args []string, streams IO) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	return RunContext(ctx, args, streams)
}

// RunContext executes the kottos CLI under ctx and returns the process exit code.
func RunContext(ctx context.Context, args []string, streams IO) int {
	if streams.In == nil {
		streams.In = os.Stdin
	}
	if streams.Out == nil {
		streams.Out = os.Stdout
	}
	if streams.Err == nil {
		streams.Err = os.Stderr
	}

	cmd, flags, err := parseArgs(args)
	if err != nil {
		reqID := ensureRequestID(flags.RequestID)
		return writeError(streams, flags.JSON, cmd, reqID, "invalid_arguments", err)
	}

	if cmd == "" || cmd == "help" || flags.Help {
		printHelp(streams.Out)
		return 0
	}

	reqID := ensureRequestID(flags.RequestID)
	if cmd == remote.Command {
		return serveHost(ctx, flags, reqID, streams)
	}
	if cmd == runOwnerCommand {
		return ownRun(ctx, streams.In)
	}
	host := flags.Host
	if host == "" && cmd != "version" {
		// Installers ask a binary for its own version, whatever the environment.
		host = os.Getenv(hostEnv)
	}
	if host != "" && slices.Contains([]string{"version", "open", "connect", "status", "close", "evidence", "image", "cache", "snapshot", "run"}, cmd) {
		return runOnHost(ctx, host, cmd, flags, reqID, streams)
	}
	return runCommand(ctx, cmd, flags, reqID, streams)
}

func runCommand(ctx context.Context, cmd string, flags parsedFlags, reqID string, streams IO) int {
	switch cmd {
	case "connect":
		return writeError(streams, flags.JSON, cmd, reqID, "invalid_arguments", fmt.Errorf("connect needs --host or %s", hostEnv))

	case "version":
		return runVersion(flags, reqID, streams)

	case "open":
		return runOpen(ctx, flags, reqID, streams)

	case "status":
		return runStatus(flags, reqID, streams)

	case "close":
		return runClose(flags, reqID, streams)

	case "evidence":
		return runEvidence(flags, reqID, streams)

	case "image":
		return runImage(ctx, flags, reqID, streams)

	case "cache":
		return runCacheCommand(ctx, flags, reqID, streams)

	case "snapshot":
		return runSnapshot(ctx, flags, reqID, streams)

	case "run":
		return runHere(ctx, flags, reqID, streams)

	default:
		return writeError(streams, flags.JSON, cmd, reqID, "unknown_command", fmt.Errorf("unknown command %q (expected open, connect, status, close, evidence, image, cache, snapshot, run, version, or help)", cmd))
	}
}

func currentBuildInfo() buildinfo.Info {
	info := buildinfo.Current()
	if strings.TrimSpace(Version) != "" && Version != "dev" && info.Version == "dev" {
		info.Version = Version
	}
	return info
}

func runVersion(flags parsedFlags, reqID string, streams IO) int {
	if len(flags.Args) != 0 {
		return writeError(streams, flags.JSON, "version", reqID, "invalid_arguments", errors.New("usage: kottos version [--require-protocol <n>] [--request-id <id>] [--json]"))
	}

	if strings.TrimSpace(flags.RequireProtocol) != "" {
		required, err := strconv.Atoi(strings.TrimSpace(flags.RequireProtocol))
		if err != nil || required < 1 {
			return writeError(streams, flags.JSON, "version", reqID, "invalid_arguments", fmt.Errorf("invalid --require-protocol %q: expected positive integer", flags.RequireProtocol))
		}
		if err := buildinfo.CheckProtocol(required); err != nil {
			return writeError(streams, flags.JSON, "version", reqID, errorCode(err), err)
		}
	}

	info := currentBuildInfo()
	return writeResult(streams, flags.JSON, jsonEnvelope{
		OK:        true,
		RequestID: reqID,
		Command:   "version",
		Version:   info.Version,
		Build:     &info,
	})
}

func runOpen(ctx context.Context, flags parsedFlags, reqID string, streams IO) int {
	if len(flags.Args) != 1 {
		return writeError(streams, flags.JSON, "open", reqID, "invalid_arguments", errors.New("usage: kottos open <profile> [--overlay <path>] [--policy <file>] [--owner <name>] [--ttl <duration>] [--max-slots <n>] [--request-id <id>] [--state-dir <dir>] [--json]"))
	}

	var ttl time.Duration
	if strings.TrimSpace(flags.TTL) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(flags.TTL))
		if err != nil || d < time.Millisecond {
			return writeError(streams, flags.JSON, "open", reqID, "invalid_arguments", fmt.Errorf("invalid --ttl %q: expected duration >= 1ms (e.g. 30m, 60s)", flags.TTL))
		}
		ttl = d
	}

	var evidenceTTL time.Duration
	if strings.TrimSpace(flags.EvidenceTTL) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(flags.EvidenceTTL))
		if err != nil || d < time.Millisecond {
			return writeError(streams, flags.JSON, "open", reqID, "invalid_arguments", fmt.Errorf("invalid --evidence-ttl %q: expected duration >= 1ms (e.g. 1h, 30s)", flags.EvidenceTTL))
		}
		evidenceTTL = d
	}

	var maxSlots int
	if strings.TrimSpace(flags.MaxSlots) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(flags.MaxSlots))
		if err != nil || n <= 0 {
			return writeError(streams, flags.JSON, "open", reqID, "invalid_arguments", fmt.Errorf("invalid --max-slots %q: expected positive integer", flags.MaxSlots))
		}
		maxSlots = n
	}

	policy, err := sandbox.LoadPolicy(flags.Policy)
	if err != nil {
		return writeError(streams, flags.JSON, "open", reqID, errorCode(err), err)
	}

	mgr, err := openManager(flags.StateDir)
	if err != nil {
		return writeError(streams, flags.JSON, "open", reqID, "state_error", err)
	}
	defer mgr.CloseStore()

	img, p, err := mgr.ResolveImage(ctx, flags.Args[0])
	if err == nil && img == nil {
		p, err = profile.Resolve(flags.Args[0], defaultProfileSearchDirs())
	}
	if err != nil {
		return writeError(streams, flags.JSON, "open", reqID, errorCode(err), err)
	}

	port := 0
	if flags.Port != "" {
		if port, err = strconv.Atoi(flags.Port); err != nil || port < 1 || port > 65535 {
			return writeError(streams, flags.JSON, "open", reqID, "invalid_arguments", fmt.Errorf("invalid port %q", flags.Port))
		}
	}

	res, err := mgr.Open(ctx, session.OpenOptions{
		PreferredPort: port,
		Profile:       p,
		Image:         img,
		Policy:        policy,
		Overlay:       flags.Overlay,
		RequestID:     reqID,
		Owner:         flags.Owner,
		TTL:           ttl,
		MaxSlots:      maxSlots,
		EvidenceTTL:   evidenceTTL,
		KottosVersion: currentBuildInfo().Version,
	})
	if err != nil {
		return writeError(streams, flags.JSON, "open", reqID, errorCode(err), err)
	}

	return writeResult(streams, flags.JSON, jsonEnvelope{
		OK:        true,
		RequestID: reqID,
		Command:   "open",
		Reused:    res.Reused,
		Session:   &res.Session,
	})
}

func runStatus(flags parsedFlags, reqID string, streams IO) int {
	if len(flags.Args) > 1 {
		return writeError(streams, flags.JSON, "status", reqID, "invalid_arguments", errors.New("usage: kottos status [<session-id>] [--all] [--request-id <id>] [--state-dir <dir>] [--json]"))
	}

	mgr, err := openManager(flags.StateDir)
	if err != nil {
		return writeError(streams, flags.JSON, "status", reqID, "state_error", err)
	}
	defer mgr.CloseStore()

	if len(flags.Args) == 1 {
		sess, err := mgr.Get(flags.Args[0])
		if err != nil {
			return writeError(streams, flags.JSON, "status", reqID, errorCode(err), err)
		}
		return writeResult(streams, flags.JSON, jsonEnvelope{
			OK:        true,
			RequestID: reqID,
			Command:   "status",
			Session:   sess,
			Sessions:  &[]session.Session{*sess},
		})
	}

	sessions, err := mgr.List(flags.All)
	if err != nil {
		return writeError(streams, flags.JSON, "status", reqID, "state_error", err)
	}

	if sessions == nil {
		sessions = []session.Session{}
	}
	return writeResult(streams, flags.JSON, jsonEnvelope{
		OK:        true,
		RequestID: reqID,
		Command:   "status",
		Sessions:  &sessions,
	})
}

func runClose(flags parsedFlags, reqID string, streams IO) int {
	if len(flags.Args) != 1 {
		return writeError(streams, flags.JSON, "close", reqID, "invalid_arguments", errors.New("usage: kottos close <session-id> [--result pass|fail|canceled|unknown] [--summary <text>] [--artifact <path>] [--screenshot <path>] [--evidence-ttl <duration>] [--policy <file>] [--request-id <id>] [--state-dir <dir>] [--json]"))
	}

	var evidenceTTL time.Duration
	if strings.TrimSpace(flags.EvidenceTTL) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(flags.EvidenceTTL))
		if err != nil || d < time.Millisecond {
			return writeError(streams, flags.JSON, "close", reqID, "invalid_arguments", fmt.Errorf("invalid --evidence-ttl %q: expected duration >= 1ms (e.g. 1h, 30s)", flags.EvidenceTTL))
		}
		evidenceTTL = d
	}

	var policy *sandbox.Policy
	if flags.Policy != "" || evidenceTTL > 0 {
		var err error
		policy, err = sandbox.LoadPolicy(flags.Policy)
		if err != nil {
			return writeError(streams, flags.JSON, "close", reqID, errorCode(err), err)
		}
	}

	mgr, err := openManager(flags.StateDir)
	if err != nil {
		return writeError(streams, flags.JSON, "close", reqID, "state_error", err)
	}
	defer mgr.CloseStore()

	res, err := mgr.CloseWithOptions(flags.Args[0], session.CloseOptions{
		RequestID:   reqID,
		Outcome:     flags.Result,
		Summary:     flags.Summary,
		Artifacts:   flags.Artifacts,
		Screenshots: flags.Screenshots,
		EvidenceTTL: evidenceTTL,
		Policy:      policy,
	})
	if err != nil {
		return writeError(streams, flags.JSON, "close", reqID, errorCode(err), err)
	}

	return writeResult(streams, flags.JSON, jsonEnvelope{
		OK:            true,
		RequestID:     reqID,
		Command:       "close",
		AlreadyClosed: res.AlreadyClosed,
		Session:       &res.Session,
	})
}

func runEvidence(flags parsedFlags, reqID string, streams IO) int {
	if len(flags.Args) == 0 {
		return writeError(streams, flags.JSON, "evidence", reqID, "invalid_arguments", errors.New("usage: kottos evidence [show|logs|add|export] <session-id> ..."))
	}

	sub := flags.Args[0]
	rest := flags.Args[1:]
	switch sub {
	case "show", "logs", "add", "export":
	default:
		// Shorthand: `kottos evidence <session-id>` means `show`.
		rest = flags.Args
		sub = "show"
	}

	mgr, err := openManager(flags.StateDir)
	if err != nil {
		return writeError(streams, flags.JSON, "evidence", reqID, "state_error", err)
	}
	defer mgr.CloseStore()

	env := jsonEnvelope{OK: true, RequestID: reqID, Command: "evidence"}
	switch sub {
	case "show":
		if len(rest) != 1 {
			return writeError(streams, flags.JSON, "evidence", reqID, "invalid_arguments", errors.New("usage: kottos evidence [show] <session-id> [--state-dir <dir>] [--json]"))
		}
		env.Evidence, err = mgr.Evidence(rest[0])

	case "logs":
		if len(rest) != 1 {
			return writeError(streams, flags.JSON, "evidence", reqID, "invalid_arguments", errors.New("usage: kottos evidence logs <session-id> [--state-dir <dir>] [--json]"))
		}
		var logText string
		logText, err = mgr.EvidenceLogs(rest[0])
		env.Logs = &logText

	case "add":
		if len(rest) < 2 {
			return writeError(streams, flags.JSON, "evidence", reqID, "invalid_arguments", errors.New("usage: kottos evidence add <session-id> <file>... [--kind artifact|screenshot] [--state-dir <dir>] [--json]"))
		}
		env.Artifacts, err = mgr.AddArtifacts(rest[0], rest[1:], flags.Kind)

	case "export":
		if len(rest) != 1 || strings.TrimSpace(flags.Out) == "" {
			return writeError(streams, flags.JSON, "evidence", reqID, "invalid_arguments", errors.New("usage: kottos evidence export <session-id> --out <dir-or-tar.gz> [--state-dir <dir>] [--json]"))
		}
		env.Export, err = mgr.ExportEvidence(rest[0], flags.Out)
	}
	if err != nil {
		return writeError(streams, flags.JSON, "evidence", reqID, errorCode(err), err)
	}
	return writeResult(streams, flags.JSON, env)
}

func openManager(stateDir string) (*session.Manager, error) {
	if strings.TrimSpace(stateDir) == "" {
		var err error
		stateDir, err = session.DefaultStateDir()
		if err != nil {
			return nil, err
		}
	}
	mgr, err := session.NewManager(stateDir)
	if err == nil {
		mgr.RemoveOldRuns()
	}
	return mgr, err
}

func defaultProfileSearchDirs() []string {
	dirs := []string{}
	if wd, err := os.Getwd(); err == nil {
		dirs = append(dirs, filepath.Join(wd, "examples"), filepath.Join(wd, "profiles"))
	}
	return dirs
}

func parseArgs(args []string) (string, parsedFlags, error) {
	var flags parsedFlags
	var cmd string
	var positional []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			name, value, hasEq := strings.Cut(arg, "=")
			switch name {
			case "--json":
				flags.JSON = true
			case "--host":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				if v == "" {
					return cmd, flags, errors.New("flag --host requires a value")
				}
				flags.Host = v
				i = next
			case "--cancel":
				flags.Cancel = true
			case "--timeout":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.Timeout = v
				i = next
			case "--files", "--port", "--offset":
				if cmd != remote.Command {
					return cmd, flags, fmt.Errorf("unknown flag %q", name)
				}
				if name == "--files" {
					flags.Files = true
					continue
				}
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				if name == "--offset" {
					flags.Offset = v
				} else {
					flags.Port = v
				}
				i = next
			case "--digest":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.Digest = v
				i = next
			case "--no-cache":
				flags.NoCache = true
			case "--all", "-a":
				flags.All = true
			case "--help", "-h":
				flags.Help = true
			case "--request-id":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.RequestID = v
				i = next
			case "--state-dir":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.StateDir = v
				i = next
			case "--overlay":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.Overlay = v
				i = next
			case "--policy":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.Policy = v
				i = next
			case "--owner":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.Owner = v
				i = next
			case "--ttl":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.TTL = v
				i = next
			case "--evidence-ttl":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.EvidenceTTL = v
				i = next
			case "--max-slots":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.MaxSlots = v
				i = next
			case "--result", "--outcome":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.Result = v
				i = next
			case "--summary":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.Summary = v
				i = next
			case "--artifact":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.Artifacts = append(flags.Artifacts, v)
				i = next
			case "--screenshot":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.Screenshots = append(flags.Screenshots, v)
				i = next
			case "--kind":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.Kind = v
				i = next
			case "--out", "-o":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.Out = v
				i = next
			case "--require-protocol":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.RequireProtocol = v
				i = next
			case "--max-bytes":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.MaxBytes = v
				i = next
			case "--if-latest":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.IfLatest = v
				i = next
			case "--env", "--same-output":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				if name == "--env" {
					flags.Env = append(flags.Env, v)
				} else {
					flags.SameOutput = append(flags.SameOutput, v)
				}
				i = next
			default:
				return cmd, flags, fmt.Errorf("unknown flag %q", name)
			}
			continue
		}

		if cmd == "" {
			cmd = arg
		} else if cmd == "run" {
			// The rest belongs to the command that run starts.
			positional = args[i:]
			break
		} else {
			positional = append(positional, arg)
		}
	}

	flags.Args = positional
	return cmd, flags, nil
}

func takeFlagValue(name, value string, hasEq bool, args []string, idx int) (string, int, error) {
	if hasEq {
		if strings.TrimSpace(value) == "" {
			return "", idx, fmt.Errorf("flag %s requires a value", name)
		}
		return value, idx, nil
	}
	if idx+1 >= len(args) {
		return "", idx, fmt.Errorf("flag %s requires a value", name)
	}
	return args[idx+1], idx + 1, nil
}

func ensureRequestID(provided string) string {
	if strings.TrimSpace(provided) != "" {
		return strings.TrimSpace(provided)
	}
	id, err := session.NewID("req", 8)
	if err != nil {
		return "req_fallback"
	}
	return id
}

func errorCode(err error) string {
	switch {
	case errors.Is(err, remote.ErrInvalidHost), errors.Is(err, remote.ErrUnsafeArchive):
		return "invalid_arguments"
	case errors.Is(err, remote.ErrConnection):
		return "connection_failed"
	case errors.Is(err, remote.ErrUnavailable):
		return "remote_unavailable"
	case errors.Is(err, remote.ErrPortUnavailable):
		return "port_unavailable"
	case errors.Is(err, remote.ErrForwardingRefused):
		return "forwarding_refused"
	case errors.Is(err, buildinfo.ErrIncompatibleProtocol):
		return "incompatible_protocol"
	case errors.Is(err, profile.ErrUnsupportedVersion):
		return "unsupported_profile_version"
	case errors.Is(err, profile.ErrInvalidProfile):
		return "invalid_profile"
	case errors.Is(err, profile.ErrNotFound):
		return "profile_not_found"
	case errors.Is(err, worktree.ErrNotWorktree):
		return "not_a_worktree"
	case errors.Is(err, worktree.ErrIncomplete):
		return "incomplete_worktree"
	case errors.Is(err, worktree.ErrSecretFiles):
		return "secret_files"
	case errors.Is(err, worktree.ErrTooLarge):
		return "worktree_too_large"
	case errors.Is(err, worktree.ErrChanged):
		return "worktree_changed"
	case errors.Is(err, session.ErrImageNotFound):
		return "image_not_found"
	case errors.Is(err, session.ErrInvalidImage):
		return "invalid_image"
	case errors.Is(err, session.ErrChannelChanged):
		return "channel_changed"
	case errors.Is(err, session.ErrSessionNotFound):
		return "session_not_found"
	case errors.Is(err, session.ErrEvidenceExpired):
		return "evidence_expired"
	case errors.Is(err, session.ErrInvalidArtifact):
		return "invalid_artifact"
	case errors.Is(err, session.ErrRedactionUnavailable):
		return "redaction_unavailable"
	case errors.Is(err, session.ErrRunNotFound):
		return "run_not_found"
	case errors.Is(err, errRunLost):
		return "run_lost"
	case errors.Is(err, session.ErrRequestIDConflict):
		return "request_id_conflict"
	case errors.Is(err, session.ErrDiskFull):
		return "disk_full"
	case errors.Is(err, session.ErrSessionStarting):
		return "session_starting"
	case errors.Is(err, session.ErrBusy):
		return "busy"
	case errors.Is(err, session.ErrInvalidOption):
		return "invalid_arguments"
	case errors.Is(err, session.ErrInvalidOverlay):
		return "invalid_overlay"
	case errors.Is(err, sandbox.ErrDenied):
		return "permission_denied"
	case errors.Is(err, sandbox.ErrToolMismatch):
		return "tool_mismatch"
	case errors.Is(err, sandbox.ErrRunFailed):
		return "run_failed"
	case errors.Is(err, sandbox.ErrInvalidPolicy):
		return "invalid_policy"
	case errors.Is(err, sandbox.ErrUnavailable):
		return "sandbox_unavailable"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, sandbox.ErrRunTimeout):
		return "timeout"
	case errors.Is(err, session.ErrStartFailed):
		return "start_failed"
	default:
		return "internal_error"
	}
}

func writeJSON(w io.Writer, env jsonEnvelope) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(env)
	if env.OK {
		return 0
	}
	return 1
}

func writeError(streams IO, asJSON bool, cmd, reqID, code string, err error) int {
	return writeFailure(streams, asJSON, jsonEnvelope{
		RequestID: reqID,
		Command:   cmd,
		Error:     &jsonError{Code: code, Message: err.Error()},
	})
}

func writeFailure(streams IO, asJSON bool, env jsonEnvelope) int {
	if asJSON {
		return writeJSON(streams.Out, env)
	}
	where := ""
	if env.Host != "" {
		where = ", host: " + env.Host
	}
	fmt.Fprintf(streams.Err, "error [%s]: %s (request_id: %s%s)\n", env.Error.Code, env.Error.Message, env.RequestID, where)
	return 1
}

func printHelp(w io.Writer) {
	fmt.Fprint(w, `Nostreka Kottos — A hundred hands for your agents.

Usage:
  kottos open <profile> [--overlay <path>] [--policy <file>] [--owner <name>] [--ttl <duration>] [--evidence-ttl <duration>] [--max-slots <n>] [--request-id <id>] [--state-dir <dir>] [--json]
  kottos status [<session-id>] [--all] [--request-id <id>] [--state-dir <dir>] [--json]
  kottos close <session-id> [--result pass|fail|canceled|unknown] [--summary <text>] [--artifact <path>] [--screenshot <path>] [--evidence-ttl <duration>] [--policy <file>] [--request-id <id>] [--state-dir <dir>] [--json]
  kottos evidence [show] <session-id> [--request-id <id>] [--state-dir <dir>] [--json]
  kottos evidence logs <session-id> [--request-id <id>] [--state-dir <dir>] [--json]
  kottos evidence add <session-id> <file>... [--kind artifact|screenshot] [--request-id <id>] [--state-dir <dir>] [--json]
  kottos evidence export <session-id> --out <dir-or-tar.gz> [--request-id <id>] [--state-dir <dir>] [--json]
  kottos image add <dir> [--state-dir <dir>] [--json]
  kottos image promote <name>@<id> [--if-latest <id>|none] [--state-dir <dir>] [--json]
  kottos image list [<name>] [--state-dir <dir>] [--json]
  kottos image gc [--max-bytes <n>] [--state-dir <dir>] [--json]
  kottos cache list [--state-dir <dir>] [--json]
  kottos cache gc [--max-bytes <n>] [--policy <file>] [--state-dir <dir>] [--json]
  kottos snapshot [<dir>] --out <dir> [--max-bytes <n>] [--json]
  kottos run [--env <name>[=<value>]]... [--same-output <command>]... [--timeout <duration>] [--no-cache] [--owner <name>] [--max-bytes <n>] [--policy <file>] [--request-id <id>] [--json] [--] <command> [<argument>...]
  kottos run --request-id <id> --host <destination> [--cancel] [--json]
  kottos version [--require-protocol <n>] [--json]
  kottos connect <session-id> --host <destination> [--json]

Another machine:
  With --host <destination> every command runs on that machine through ssh.
  KOTTOS_HOST does the same for every command but version. open also forwards
  the endpoint to this machine, and connect restores that tunnel. Files given to
  a command are local, while profiles, --policy and --state-dir are on the host.

Snapshots:
  snapshot copies the files of the Git worktree around <dir> (default: here) to
  the new directory --out, with changes that are not committed and new files but
  without ignored ones. With --host, --out is on the host.

Commands:
  run executes a trusted command, such as a test suite, on a snapshot of the Git
  worktree around the current directory and removes the snapshot afterwards. The
  output and the exit status are those of the command, or 125 when Kottos fails.
  Ignored files such as node_modules are missing, so install them in the command:
  kottos run --host build-host -- sh -c 'pnpm install && pnpm test'
  Downloads and compiled packages stay in a cache for the next run of the project.
  After --timeout (default: 1h) the command is stopped. On another machine it
  survives a lost connection: run reconnects, and later the same --request-id
  without a command continues its output and returns the result, or stops it with
  --cancel. The same --request-id never starts a command twice.

Profile targets:
  A path to a profile JSON file, a directory containing kottos.profile.json,
  or a profile name/reference (e.g. hello-app or hello-app@local) resolved from ./examples or ./profiles.
  <name>@latest, <name>@previous and <name>@sha256:<digest> open an image from the store.

Permissions:
  An environment reaches only its project directory and a private loopback
  network. A profile can request more, and the policy file can grant it
  (default: ~/.config/kottos/policy.json).
`)
}
