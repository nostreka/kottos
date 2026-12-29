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
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/nostreka/kottos/internal/profile"
	"github.com/nostreka/kottos/internal/sandbox"
	"github.com/nostreka/kottos/internal/session"
)

// Version is overridden at build time via ldflags when building releases.
var Version = "dev"

// IO groups standard streams for testability.
type IO struct {
	Out io.Writer
	Err io.Writer
}

type jsonError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type jsonEnvelope struct {
	OK            bool               `json:"ok"`
	RequestID     string             `json:"request_id,omitempty"`
	Command       string             `json:"command,omitempty"`
	Version       string             `json:"version,omitempty"`
	Reused        bool               `json:"reused,omitempty"`
	AlreadyClosed bool               `json:"already_closed,omitempty"`
	Session       *session.Session   `json:"session,omitempty"`
	Sessions      *[]session.Session `json:"sessions,omitempty"`
	Error         *jsonError         `json:"error,omitempty"`
}

type parsedFlags struct {
	JSON      bool
	RequestID string
	StateDir  string
	Overlay   string
	Policy    string
	Owner     string
	TTL       string
	MaxSlots  string
	All       bool
	Help      bool
	Args      []string
}

// Run executes the kottos CLI with OS signal handling and returns the process exit code.
func Run(args []string, streams IO) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	return RunContext(ctx, args, streams)
}

// RunContext executes the kottos CLI under ctx and returns the process exit code.
func RunContext(ctx context.Context, args []string, streams IO) int {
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

	switch cmd {
	case "version":
		if flags.JSON {
			return writeJSON(streams.Out, jsonEnvelope{
				OK:        true,
				RequestID: reqID,
				Command:   "version",
				Version:   Version,
			})
		}
		fmt.Fprintf(streams.Out, "kottos %s (profile contract v%d)\n", Version, profile.SupportedVersion)
		return 0

	case "open":
		return runOpen(ctx, flags, reqID, streams)

	case "status":
		return runStatus(flags, reqID, streams)

	case "close":
		return runClose(flags, reqID, streams)

	default:
		return writeError(streams, flags.JSON, cmd, reqID, "unknown_command", fmt.Errorf("unknown command %q (expected open, status, close, version, or help)", cmd))
	}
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

	var maxSlots int
	if strings.TrimSpace(flags.MaxSlots) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(flags.MaxSlots))
		if err != nil || n <= 0 {
			return writeError(streams, flags.JSON, "open", reqID, "invalid_arguments", fmt.Errorf("invalid --max-slots %q: expected positive integer", flags.MaxSlots))
		}
		maxSlots = n
	}

	searchDirs := defaultProfileSearchDirs()
	p, err := profile.Resolve(flags.Args[0], searchDirs)
	if err != nil {
		return writeError(streams, flags.JSON, "open", reqID, errorCode(err), err)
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

	res, err := mgr.Open(ctx, session.OpenOptions{
		Profile:   p,
		Policy:    policy,
		Overlay:   flags.Overlay,
		RequestID: reqID,
		Owner:     flags.Owner,
		TTL:       ttl,
		MaxSlots:  maxSlots,
	})
	if err != nil {
		return writeError(streams, flags.JSON, "open", reqID, errorCode(err), err)
	}

	if flags.JSON {
		return writeJSON(streams.Out, jsonEnvelope{
			OK:        true,
			RequestID: reqID,
			Command:   "open",
			Reused:    res.Reused,
			Session:   &res.Session,
		})
	}

	statusNote := "opened"
	if res.Reused {
		statusNote = "reused"
	}
	fmt.Fprintf(streams.Out, "session:    %s (%s)\n", res.Session.ID, statusNote)
	fmt.Fprintf(streams.Out, "state:      %s\n", res.Session.State)
	if res.Session.Slot > 0 {
		fmt.Fprintf(streams.Out, "slot:       %d\n", res.Session.Slot)
	}
	if res.Session.Owner != "" {
		fmt.Fprintf(streams.Out, "owner:      %s\n", res.Session.Owner)
	}
	fmt.Fprintf(streams.Out, "profile:    %s (v%d)\n", formatProfileRef(res.Session), res.Session.ProfileVersion)
	if res.Session.Endpoint != "" {
		fmt.Fprintf(streams.Out, "endpoint:   %s\n", res.Session.Endpoint)
	}
	if res.Session.Network != "" {
		fmt.Fprintf(streams.Out, "network:    %s\n", res.Session.Network)
	}
	if res.Session.VolumeDir != "" {
		fmt.Fprintf(streams.Out, "volume:     %s\n", res.Session.VolumeDir)
	}
	if res.Session.Overlay != "" {
		fmt.Fprintf(streams.Out, "overlay:    %s\n", res.Session.Overlay)
	}
	if res.Session.ExpiresAt != nil {
		fmt.Fprintf(streams.Out, "expires_at: %s\n", res.Session.ExpiresAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(streams.Out, "pid:        %d\n", res.Session.PID)
	fmt.Fprintf(streams.Out, "log:        %s\n", res.Session.LogPath)
	fmt.Fprintf(streams.Out, "request_id: %s\n", reqID)
	return 0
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
		if flags.JSON {
			list := []session.Session{*sess}
			return writeJSON(streams.Out, jsonEnvelope{
				OK:        true,
				RequestID: reqID,
				Command:   "status",
				Session:   sess,
				Sessions:  &list,
			})
		}
		printSessionDetail(streams.Out, *sess, reqID)
		return 0
	}

	sessions, err := mgr.List(flags.All)
	if err != nil {
		return writeError(streams, flags.JSON, "status", reqID, "state_error", err)
	}

	if flags.JSON {
		if sessions == nil {
			sessions = []session.Session{}
		}
		return writeJSON(streams.Out, jsonEnvelope{
			OK:        true,
			RequestID: reqID,
			Command:   "status",
			Sessions:  &sessions,
		})
	}

	if len(sessions) == 0 {
		fmt.Fprintf(streams.Out, "No active sessions. (request_id: %s)\n", reqID)
		return 0
	}

	tw := tabwriter.NewWriter(streams.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SESSION\tSLOT\tSTATE\tOWNER\tPROFILE\tENDPOINT\tPID\tREQUEST_ID")
	for _, s := range sessions {
		slotStr := "-"
		if s.Slot > 0 {
			slotStr = strconv.Itoa(s.Slot)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
			s.ID, slotStr, s.State, s.Owner, formatProfileRef(s), s.Endpoint, s.PID, s.RequestID)
	}
	_ = tw.Flush()
	fmt.Fprintf(streams.Out, "request_id: %s\n", reqID)
	return 0
}

func runClose(flags parsedFlags, reqID string, streams IO) int {
	if len(flags.Args) != 1 {
		return writeError(streams, flags.JSON, "close", reqID, "invalid_arguments", errors.New("usage: kottos close <session-id> [--request-id <id>] [--state-dir <dir>] [--json]"))
	}

	mgr, err := openManager(flags.StateDir)
	if err != nil {
		return writeError(streams, flags.JSON, "close", reqID, "state_error", err)
	}
	defer mgr.CloseStore()

	res, err := mgr.Close(flags.Args[0], reqID)
	if err != nil {
		return writeError(streams, flags.JSON, "close", reqID, errorCode(err), err)
	}

	if flags.JSON {
		return writeJSON(streams.Out, jsonEnvelope{
			OK:            true,
			RequestID:     reqID,
			Command:       "close",
			AlreadyClosed: res.AlreadyClosed,
			Session:       &res.Session,
		})
	}

	note := "closed"
	if res.AlreadyClosed {
		note = "already closed"
	}
	fmt.Fprintf(streams.Out, "session:    %s (%s)\n", res.Session.ID, note)
	fmt.Fprintf(streams.Out, "state:      %s\n", res.Session.State)
	fmt.Fprintf(streams.Out, "request_id: %s\n", reqID)
	return 0
}

func openManager(stateDir string) (*session.Manager, error) {
	if strings.TrimSpace(stateDir) == "" {
		var err error
		stateDir, err = session.DefaultStateDir()
		if err != nil {
			return nil, err
		}
	}
	return session.NewManager(stateDir)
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
			case "--max-slots":
				v, next, err := takeFlagValue(name, value, hasEq, args, i)
				if err != nil {
					return cmd, flags, err
				}
				flags.MaxSlots = v
				i = next
			default:
				return cmd, flags, fmt.Errorf("unknown flag %q", name)
			}
			continue
		}

		if cmd == "" {
			cmd = arg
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
	case errors.Is(err, profile.ErrUnsupportedVersion):
		return "unsupported_profile_version"
	case errors.Is(err, profile.ErrInvalidProfile):
		return "invalid_profile"
	case errors.Is(err, profile.ErrNotFound):
		return "profile_not_found"
	case errors.Is(err, session.ErrSessionNotFound):
		return "session_not_found"
	case errors.Is(err, session.ErrRequestIDConflict):
		return "request_id_conflict"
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
	case errors.Is(err, sandbox.ErrInvalidPolicy):
		return "invalid_policy"
	case errors.Is(err, sandbox.ErrUnavailable):
		return "sandbox_unavailable"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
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
	if asJSON {
		return writeJSON(streams.Out, jsonEnvelope{
			OK:        false,
			RequestID: reqID,
			Command:   cmd,
			Error: &jsonError{
				Code:    code,
				Message: err.Error(),
			},
		})
	}
	fmt.Fprintf(streams.Err, "error [%s]: %v (request_id: %s)\n", code, err, reqID)
	return 1
}

func formatProfileRef(s session.Session) string {
	if s.ProfileChannel != "" {
		return s.ProfileName + "@" + s.ProfileChannel
	}
	return s.ProfileName
}

func printSessionDetail(w io.Writer, s session.Session, reqID string) {
	fmt.Fprintf(w, "session:    %s\n", s.ID)
	fmt.Fprintf(w, "state:      %s\n", s.State)
	if s.Slot > 0 {
		fmt.Fprintf(w, "slot:       %d\n", s.Slot)
	}
	if s.Owner != "" {
		fmt.Fprintf(w, "owner:      %s\n", s.Owner)
	}
	fmt.Fprintf(w, "profile:    %s (v%d)\n", formatProfileRef(s), s.ProfileVersion)
	if s.Endpoint != "" {
		fmt.Fprintf(w, "endpoint:   %s\n", s.Endpoint)
	}
	if s.Network != "" {
		fmt.Fprintf(w, "network:    %s\n", s.Network)
	}
	if s.VolumeDir != "" {
		fmt.Fprintf(w, "volume:     %s\n", s.VolumeDir)
	}
	if s.Overlay != "" {
		fmt.Fprintf(w, "overlay:    %s\n", s.Overlay)
	}
	if s.ExpiresAt != nil {
		fmt.Fprintf(w, "expires_at: %s\n", s.ExpiresAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(w, "pid:        %d\n", s.PID)
	fmt.Fprintf(w, "log:        %s\n", s.LogPath)
	fmt.Fprintf(w, "opened_by:  %s\n", s.RequestID)
	fmt.Fprintf(w, "request_id: %s\n", reqID)
}

func printHelp(w io.Writer) {
	fmt.Fprint(w, `Nostreka Kottos — A hundred hands for your agents.

Usage:
  kottos open <profile> [--overlay <path>] [--policy <file>] [--owner <name>] [--ttl <duration>] [--max-slots <n>] [--request-id <id>] [--state-dir <dir>] [--json]
  kottos status [<session-id>] [--all] [--request-id <id>] [--state-dir <dir>] [--json]
  kottos close <session-id> [--request-id <id>] [--state-dir <dir>] [--json]
  kottos version [--json]

Profile targets:
  A path to a profile JSON file, a directory containing kottos.profile.json,
  or a profile name/reference (e.g. hello-app or hello-app@local) resolved from ./examples or ./profiles.

Permissions:
  An environment reaches only its project directory and a private loopback
  network. A profile can request more, and the policy file can grant it
  (default: ~/.config/kottos/policy.json).
`)
}
