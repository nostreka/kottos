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

	"github.com/nostreka/kottos/internal/buildinfo"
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
	OK            bool                    `json:"ok"`
	RequestID     string                  `json:"request_id,omitempty"`
	Command       string                  `json:"command,omitempty"`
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
	Args            []string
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

	default:
		return writeError(streams, flags.JSON, cmd, reqID, "unknown_command", fmt.Errorf("unknown command %q (expected open, status, close, evidence, image, version, or help)", cmd))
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
	if flags.JSON {
		return writeJSON(streams.Out, jsonEnvelope{
			OK:        true,
			RequestID: reqID,
			Command:   "version",
			Version:   info.Version,
			Build:     &info,
		})
	}
	fmt.Fprintf(streams.Out, "kottos %s (commit %s, protocol v%d, profile contract v%d, source %s)\n",
		info.Version, info.Commit, info.ProtocolVersion, info.ProfileVersion, info.SourceRepo)
	return 0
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

	res, err := mgr.Open(ctx, session.OpenOptions{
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
	if res.Session.ArtifactsDir != "" {
		fmt.Fprintf(streams.Out, "artifacts:  %s\n", res.Session.ArtifactsDir)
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
	if res.Session.Outcome != "" {
		fmt.Fprintf(streams.Out, "outcome:    %s\n", res.Session.Outcome)
	}
	if res.Session.EvidenceExpiresAt != nil && !res.Session.EvidenceExpired {
		fmt.Fprintf(streams.Out, "evidence_until: %s\n", res.Session.EvidenceExpiresAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(streams.Out, "request_id: %s\n", reqID)
	return 0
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

	switch sub {
	case "show":
		if len(rest) != 1 {
			return writeError(streams, flags.JSON, "evidence", reqID, "invalid_arguments", errors.New("usage: kottos evidence [show] <session-id> [--state-dir <dir>] [--json]"))
		}
		report, err := mgr.Evidence(rest[0])
		if err != nil {
			return writeError(streams, flags.JSON, "evidence", reqID, errorCode(err), err)
		}
		if flags.JSON {
			return writeJSON(streams.Out, jsonEnvelope{
				OK:        true,
				RequestID: reqID,
				Command:   "evidence",
				Evidence:  report,
			})
		}
		printEvidenceReport(streams.Out, *report, reqID)
		return 0

	case "logs":
		if len(rest) != 1 {
			return writeError(streams, flags.JSON, "evidence", reqID, "invalid_arguments", errors.New("usage: kottos evidence logs <session-id> [--state-dir <dir>] [--json]"))
		}
		logText, err := mgr.EvidenceLogs(rest[0])
		if err != nil {
			return writeError(streams, flags.JSON, "evidence", reqID, errorCode(err), err)
		}
		if flags.JSON {
			return writeJSON(streams.Out, jsonEnvelope{
				OK:        true,
				RequestID: reqID,
				Command:   "evidence",
				Logs:      &logText,
			})
		}
		fmt.Fprint(streams.Out, logText)
		if logText != "" && !strings.HasSuffix(logText, "\n") {
			fmt.Fprintln(streams.Out)
		}
		return 0

	case "add":
		if len(rest) < 2 {
			return writeError(streams, flags.JSON, "evidence", reqID, "invalid_arguments", errors.New("usage: kottos evidence add <session-id> <file>... [--kind artifact|screenshot] [--state-dir <dir>] [--json]"))
		}
		added, err := mgr.AddArtifacts(rest[0], rest[1:], flags.Kind)
		if err != nil {
			return writeError(streams, flags.JSON, "evidence", reqID, errorCode(err), err)
		}
		if flags.JSON {
			return writeJSON(streams.Out, jsonEnvelope{
				OK:        true,
				RequestID: reqID,
				Command:   "evidence",
				Artifacts: added,
			})
		}
		for _, a := range added {
			fmt.Fprintf(streams.Out, "added %s: %s (%d bytes, sha256=%s)\n", a.Kind, a.Path, a.SizeBytes, a.SHA256)
		}
		fmt.Fprintf(streams.Out, "request_id: %s\n", reqID)
		return 0

	case "export":
		if len(rest) != 1 || strings.TrimSpace(flags.Out) == "" {
			return writeError(streams, flags.JSON, "evidence", reqID, "invalid_arguments", errors.New("usage: kottos evidence export <session-id> --out <dir-or-tar.gz> [--state-dir <dir>] [--json]"))
		}
		res, err := mgr.ExportEvidence(rest[0], flags.Out)
		if err != nil {
			return writeError(streams, flags.JSON, "evidence", reqID, errorCode(err), err)
		}
		if flags.JSON {
			return writeJSON(streams.Out, jsonEnvelope{
				OK:        true,
				RequestID: reqID,
				Command:   "evidence",
				Export:    res,
			})
		}
		fmt.Fprintf(streams.Out, "exported:   %s (%s)\n", res.OutputPath, res.Format)
		fmt.Fprintf(streams.Out, "files:      %d (%d bytes)\n", res.FilesCount, res.TotalBytes)
		fmt.Fprintf(streams.Out, "session:    %s (%s, outcome=%s)\n", res.Report.SessionID, res.Report.State, res.Report.Outcome)
		fmt.Fprintf(streams.Out, "request_id: %s\n", reqID)
		return 0
	}
	return 1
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
	case errors.Is(err, buildinfo.ErrIncompatibleProtocol):
		return "incompatible_protocol"
	case errors.Is(err, profile.ErrUnsupportedVersion):
		return "unsupported_profile_version"
	case errors.Is(err, profile.ErrInvalidProfile):
		return "invalid_profile"
	case errors.Is(err, profile.ErrNotFound):
		return "profile_not_found"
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
	if s.ArtifactsDir != "" {
		fmt.Fprintf(w, "artifacts:  %s\n", s.ArtifactsDir)
	}
	if s.Outcome != "" {
		fmt.Fprintf(w, "outcome:    %s\n", s.Outcome)
	}
	if s.EvidenceExpiresAt != nil && !s.EvidenceExpired {
		fmt.Fprintf(w, "evidence_until: %s\n", s.EvidenceExpiresAt.UTC().Format(time.RFC3339))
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

func printEvidenceReport(w io.Writer, r session.EvidenceReport, reqID string) {
	fmt.Fprintf(w, "session:        %s\n", r.SessionID)
	fmt.Fprintf(w, "state:          %s\n", r.State)
	fmt.Fprintf(w, "outcome:        %s\n", r.Outcome)
	if r.Summary != "" {
		fmt.Fprintf(w, "summary:        %s\n", r.Summary)
	}
	if r.KottosVersion != "" {
		fmt.Fprintf(w, "kottos_version: %s\n", r.KottosVersion)
	}
	fmt.Fprintf(w, "profile:        %s (v%d, sha256=%s)\n", r.Profile.Name, r.Profile.Version, r.Profile.SHA256)
	if r.Overlay != nil {
		fmt.Fprintf(w, "overlay:        %s (sha256=%s)\n", r.Overlay.Path, r.Overlay.SHA256)
	}
	fmt.Fprintf(w, "opened_by:      %s\n", r.RequestID)
	if r.CloseRequestID != "" {
		fmt.Fprintf(w, "closed_by:      %s\n", r.CloseRequestID)
	}
	fmt.Fprintf(w, "duration_ms:    %d (startup_ms=%d)\n", r.Timings.DurationMS, r.Timings.StartupMS)
	if r.Timings.EvidenceExpiresAt != nil {
		fmt.Fprintf(w, "expires_at:     %s\n", r.Timings.EvidenceExpiresAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(w, "log:            %d bytes, %d lines (redacted)\n", r.Log.SizeBytes, r.Log.Lines)
	fmt.Fprintf(w, "artifacts:      %d (%d screenshots)\n", r.ArtifactsCount, r.ScreenshotsCount)
	for _, a := range r.Artifacts {
		fmt.Fprintf(w, "  - [%s] %s (%d bytes, sha256=%s)\n", a.Kind, a.Path, a.SizeBytes, a.SHA256)
	}
	fmt.Fprintf(w, "request_id:     %s\n", reqID)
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
  kottos version [--require-protocol <n>] [--json]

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
