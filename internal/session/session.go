package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nostreka/kottos/internal/profile"
	"github.com/nostreka/kottos/internal/sandbox"
)

// State represents the lifecycle state of a local Kottos session.
type State string

const (
	StateRunning State = "running"
	StateStopped State = "stopped"
	StateClosed  State = "closed"
)

var (
	ErrSessionNotFound   = errors.New("session not found")
	ErrRequestIDConflict = errors.New("request_id conflict")
	ErrInvalidOverlay    = errors.New("invalid overlay path")
	ErrStartFailed       = errors.New("failed to start environment")
)

// Session is the persisted record for a local Kottos environment instance.
type Session struct {
	ID                string     `json:"id"`
	State             State      `json:"state"`
	ProfileName       string     `json:"profile_name"`
	ProfileVersion    int        `json:"profile_version"`
	ProfileChannel    string     `json:"profile_channel,omitempty"`
	ProfilePath       string     `json:"profile_path"`
	Overlay           string     `json:"overlay,omitempty"`
	RequestID         string     `json:"request_id"`
	CloseRequestID    string     `json:"close_request_id,omitempty"`
	PID               int        `json:"pid"`
	PGID              int        `json:"pgid"`
	BootID            string     `json:"boot_id,omitempty"`
	ProcessStartTicks uint64     `json:"process_start_ticks,omitempty"`
	Port              int        `json:"port,omitempty"`
	Endpoint          string     `json:"endpoint,omitempty"`
	LogPath           string     `json:"log_path"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	ClosedAt          *time.Time `json:"closed_at,omitempty"`
}

// OpenOptions configures Manager.Open.
type OpenOptions struct {
	Profile *profile.Profile
	// Policy is what the operator allows. Nil allows only the defaults.
	Policy    *sandbox.Policy
	Overlay   string
	RequestID string
}

// OpenResult is returned by Manager.Open.
type OpenResult struct {
	Session Session `json:"session"`
	Reused  bool    `json:"reused,omitempty"`
}

// CloseResult is returned by Manager.Close.
type CloseResult struct {
	Session       Session `json:"session"`
	AlreadyClosed bool    `json:"already_closed,omitempty"`
}

// Manager coordinates local environment sessions under a state directory.
type Manager struct {
	StateDir string
}

// NewManager creates a Manager backed by stateDir.
func NewManager(stateDir string) (*Manager, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, errors.New("state directory must not be empty")
	}
	absDir, err := filepath.Abs(stateDir)
	if err != nil {
		return nil, fmt.Errorf("resolve state directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(absDir, "sessions"), 0o755); err != nil {
		return nil, fmt.Errorf("create state directory: %w", err)
	}
	return &Manager{StateDir: absDir}, nil
}

// DefaultStateDir returns the default per-user state directory for Kottos.
func DefaultStateDir() (string, error) {
	if envDir := strings.TrimSpace(os.Getenv("KOTTOS_STATE_DIR")); envDir != "" {
		return envDir, nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "kottos"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("determine home directory: %w", err)
	}
	return filepath.Join(home, ".local", "state", "kottos"), nil
}

// NewID generates a random prefixed identifier (e.g. "ses_..." or "req_...").
func NewID(prefix string, numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	return prefix + "_" + hex.EncodeToString(buf), nil
}

// Open starts a local environment from opts.Profile and persists its session record.
func (m *Manager) Open(ctx context.Context, opts OpenOptions) (*OpenResult, error) {
	if opts.Profile == nil {
		return nil, errors.New("profile is required")
	}
	if err := opts.Profile.Validate(); err != nil {
		return nil, err
	}

	reqID := strings.TrimSpace(opts.RequestID)
	if reqID == "" {
		var err error
		reqID, err = NewID("req", 8)
		if err != nil {
			return nil, err
		}
	}

	var overlayAbs string
	if strings.TrimSpace(opts.Overlay) != "" {
		abs, err := filepath.Abs(opts.Overlay)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidOverlay, err)
		}
		if _, err := os.Stat(abs); err != nil {
			return nil, fmt.Errorf("%w: %s", ErrInvalidOverlay, opts.Overlay)
		}
		overlayAbs = abs
	}

	existing, err := m.List(true)
	if err != nil {
		return nil, err
	}
	for _, s := range existing {
		if s.RequestID != reqID {
			continue
		}
		if s.State == StateRunning && s.ProfileName == opts.Profile.Name && s.ProfilePath == opts.Profile.SourcePath && s.Overlay == overlayAbs {
			return &OpenResult{Session: s, Reused: true}, nil
		}
		return nil, fmt.Errorf("%w: request_id %q is already associated with session %s (state=%s)", ErrRequestIDConflict, reqID, s.ID, s.State)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Refuse before anything is created or started.
	plan, err := sandbox.NewPlan(sandbox.Request{
		Profile:  opts.Profile,
		Policy:   opts.Policy,
		Overlay:  overlayAbs,
		StateDir: m.StateDir,
	})
	if err != nil {
		return nil, err
	}

	sessionID, err := NewID("ses", 6)
	if err != nil {
		return nil, err
	}

	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, fmt.Errorf("%w: allocate port: %v", ErrStartFailed, err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port

	logPath := m.logPath(sessionID)
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, fmt.Errorf("%w: create log file: %v", ErrStartFailed, err)
	}

	cmd, err := plan.Start(buildEnv(opts.Profile, port, overlayAbs, sessionID), sessionEnv(sessionID), listener, logFile)
	if err != nil {
		_ = logFile.Close()
		_ = os.Remove(logPath)
		if errors.Is(err, sandbox.ErrUnavailable) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	_ = logFile.Close()

	pid := cmd.Process.Pid
	pgid := pid
	bootID := readBootID()
	startTicks, _, _ := readProcStat(pid)
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	cleanup := func() {
		terminateProcessGroup(pgid, 2*time.Second)
		select {
		case <-waitDone:
		case <-time.After(1 * time.Second):
		}
		_ = os.Remove(m.sessionPath(sessionID))
		_ = os.Remove(logPath)
	}

	var endpoint string
	if opts.Profile.Healthcheck != nil {
		endpoint = fmt.Sprintf("http://127.0.0.1:%d", port)
		timeout := 15 * time.Second
		if opts.Profile.Healthcheck.TimeoutSeconds > 0 {
			timeout = time.Duration(opts.Profile.Healthcheck.TimeoutSeconds) * time.Second
		}
		healthURL := endpoint + opts.Profile.Healthcheck.Path
		if err := waitForHealth(ctx, healthURL, timeout, waitDone); err != nil {
			tail := readLogTail(logPath, 512)
			cleanup()
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, fmt.Errorf("open canceled and cleaned up: %w", err)
			}
			if isSandboxFailure(tail) {
				return nil, fmt.Errorf("%w: %s", sandbox.ErrUnavailable, tail)
			}
			if tail != "" {
				return nil, fmt.Errorf("%w: %v (log: %s)", ErrStartFailed, err, tail)
			}
			return nil, fmt.Errorf("%w: %v", ErrStartFailed, err)
		}
	} else {
		// Brief grace window to catch immediate startup failures.
		select {
		case err := <-waitDone:
			tail := readLogTail(logPath, 512)
			cleanup()
			if isSandboxFailure(tail) {
				return nil, fmt.Errorf("%w: %s", sandbox.ErrUnavailable, tail)
			}
			if tail != "" {
				return nil, fmt.Errorf("%w: process exited immediately (%v) (log: %s)", ErrStartFailed, err, tail)
			}
			return nil, fmt.Errorf("%w: process exited immediately (%v)", ErrStartFailed, err)
		case <-ctx.Done():
			cleanup()
			return nil, fmt.Errorf("open canceled and cleaned up: %w", ctx.Err())
		case <-time.After(150 * time.Millisecond):
		}
		endpoint = fmt.Sprintf("http://127.0.0.1:%d", port)
	}

	now := time.Now().UTC()
	sess := Session{
		ID:                sessionID,
		State:             StateRunning,
		ProfileName:       opts.Profile.Name,
		ProfileVersion:    opts.Profile.Version,
		ProfileChannel:    opts.Profile.Channel,
		ProfilePath:       opts.Profile.SourcePath,
		Overlay:           overlayAbs,
		RequestID:         reqID,
		PID:               pid,
		PGID:              pgid,
		BootID:            bootID,
		ProcessStartTicks: startTicks,
		Port:              port,
		Endpoint:          endpoint,
		LogPath:           logPath,
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	if err := m.saveSession(sess); err != nil {
		cleanup()
		return nil, fmt.Errorf("persist session: %w", err)
	}

	return &OpenResult{Session: sess}, nil
}

// Get returns a single session by ID, reconciling liveness against the OS.
func (m *Manager) Get(id string) (*Session, error) {
	sess, err := m.loadSession(id)
	if err != nil {
		return nil, err
	}
	reconciled, changed := m.reconcile(*sess)
	if changed {
		_ = m.saveSession(reconciled)
	}
	return &reconciled, nil
}

// List returns sessions sorted newest-first. When includeClosed is false, closed sessions are omitted.
func (m *Manager) List(includeClosed bool) ([]Session, error) {
	dir := filepath.Join(m.StateDir, "sessions")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []Session{}, nil
		}
		return nil, fmt.Errorf("read sessions directory: %w", err)
	}

	sessions := make([]Session, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		sess, err := m.loadSession(id)
		if err != nil {
			continue
		}
		reconciled, changed := m.reconcile(*sess)
		if changed {
			_ = m.saveSession(reconciled)
		}
		if !includeClosed && reconciled.State == StateClosed {
			continue
		}
		sessions = append(sessions, reconciled)
	}

	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].CreatedAt.Equal(sessions[j].CreatedAt) {
			return sessions[i].ID < sessions[j].ID
		}
		return sessions[i].CreatedAt.After(sessions[j].CreatedAt)
	})
	return sessions, nil
}

// Close stops the session's process group and marks the session closed.
func (m *Manager) Close(id string, requestID string) (*CloseResult, error) {
	sess, err := m.loadSession(id)
	if err != nil {
		return nil, err
	}
	if sess.State == StateClosed {
		return &CloseResult{Session: *sess, AlreadyClosed: true}, nil
	}

	if sess.State == StateRunning && isSessionGroupOwned(*sess) {
		pgid := sess.PGID
		if pgid <= 0 {
			pgid = sess.PID
		}
		terminateProcessGroup(pgid, 3*time.Second)
	}

	now := time.Now().UTC()
	sess.State = StateClosed
	sess.UpdatedAt = now
	sess.ClosedAt = &now
	if strings.TrimSpace(requestID) != "" {
		sess.CloseRequestID = strings.TrimSpace(requestID)
	}

	if err := m.saveSession(*sess); err != nil {
		return nil, fmt.Errorf("persist closed session: %w", err)
	}
	return &CloseResult{Session: *sess}, nil
}

func (m *Manager) reconcile(s Session) (Session, bool) {
	if s.State != StateRunning {
		return s, false
	}
	if !isSessionGroupOwned(s) {
		s.State = StateStopped
		s.UpdatedAt = time.Now().UTC()
		return s, true
	}
	return s, false
}

func (m *Manager) sessionPath(id string) string {
	return filepath.Join(m.StateDir, "sessions", id+".json")
}

func (m *Manager) logPath(id string) string {
	return filepath.Join(m.StateDir, "sessions", id+".log")
}

func (m *Manager) loadSession(id string) (*Session, error) {
	if strings.TrimSpace(id) == "" || strings.ContainsAny(id, `/\`) {
		return nil, fmt.Errorf("%w: %q", ErrSessionNotFound, id)
	}
	data, err := os.ReadFile(m.sessionPath(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %q", ErrSessionNotFound, id)
		}
		return nil, fmt.Errorf("read session %s: %w", id, err)
	}
	var sess Session
	if err := json.Unmarshal(data, &sess); err != nil {
		return nil, fmt.Errorf("decode session %s: %w", id, err)
	}
	return &sess, nil
}

func (m *Manager) saveSession(sess Session) error {
	dir := filepath.Join(m.StateDir, "sessions")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, sess.ID+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, m.sessionPath(sess.ID))
}

// buildEnv returns the variables of the environment. Those of the caller stay
// out, because they often hold credentials.
func buildEnv(p *profile.Profile, port int, overlay string, sessionID string) []string {
	env := make([]string, 0, len(p.Env)+4)
	for k, v := range p.Env {
		env = append(env, k+"="+v)
	}
	sort.Strings(env)
	env = append(env,
		fmt.Sprintf("%s=%d", p.EffectivePortEnv(), port),
		sessionEnv(sessionID),
		"KOTTOS_PROFILE="+p.Name,
	)
	if overlay != "" {
		env = append(env, "KOTTOS_OVERLAY="+overlay)
	}
	return env
}

func sessionEnv(sessionID string) string {
	return "KOTTOS_SESSION_ID=" + sessionID
}

// isSandboxFailure recognizes a log that ends before the command could start.
func isSandboxFailure(log string) bool {
	return strings.HasPrefix(log, "bwrap: ") || strings.HasPrefix(log, "Failed to connect to bus")
}

func waitForHealth(ctx context.Context, url string, timeout time.Duration, waitDone <-chan error) error {
	deadlineCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := &http.Client{Timeout: 1 * time.Second}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	var lastErr error
	for {
		req, err := http.NewRequestWithContext(deadlineCtx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return nil
			}
			lastErr = fmt.Errorf("healthcheck %s returned HTTP %d", url, resp.StatusCode)
		} else {
			lastErr = err
		}

		select {
		case exitErr := <-waitDone:
			if exitErr != nil {
				return fmt.Errorf("process exited before becoming healthy: %v", exitErr)
			}
			return errors.New("process exited with status 0 before becoming healthy")
		case <-deadlineCtx.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if lastErr != nil {
				return fmt.Errorf("healthcheck timed out after %s: %v", timeout, lastErr)
			}
			return fmt.Errorf("healthcheck timed out after %s", timeout)
		case <-ticker.C:
		}
	}
}

func isProcessGroupAlive(pgid int) bool {
	if pgid <= 0 {
		return false
	}
	err := syscall.Kill(-pgid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func isSessionGroupOwned(sess Session) bool {
	pgid := sess.PGID
	if pgid <= 0 {
		pgid = sess.PID
	}
	if pgid <= 0 || !isProcessGroupAlive(pgid) {
		return false
	}

	if sess.BootID != "" {
		if currentBootID := readBootID(); currentBootID != "" && currentBootID != sess.BootID {
			return false
		}
	}

	// On systems with /proc (Linux), verify process identity before treating the
	// group as belonging to this Kottos session.
	if _, err := os.Stat("/proc"); err == nil {
		if sess.PID > 0 && sess.ProcessStartTicks > 0 {
			if ticks, pgrp, ok := readProcStat(sess.PID); ok && ticks == sess.ProcessStartTicks && pgrp == pgid {
				return true
			}
		}
		// The leader may have exited while child processes still run in the same
		// process group. Recognize any live member tagged with KOTTOS_SESSION_ID.
		return hasSessionGroupMember(pgid, sess.ID)
	}

	return true
}

func readBootID() string {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// readProcStat returns (starttimeTicks, pgrp, ok) for a non-zombie process in /proc.
func readProcStat(pid int) (uint64, int, bool) {
	if pid <= 0 {
		return 0, 0, false
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, false
	}
	raw := string(data)
	closeParen := strings.LastIndexByte(raw, ')')
	if closeParen < 0 || closeParen+2 >= len(raw) {
		return 0, 0, false
	}
	fields := strings.Fields(raw[closeParen+2:])
	if len(fields) <= 19 {
		return 0, 0, false
	}
	if fields[0] == "Z" {
		return 0, 0, false
	}
	pgrp, err := strconv.Atoi(fields[2])
	if err != nil {
		return 0, 0, false
	}
	startTicks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, 0, false
	}
	return startTicks, pgrp, true
}

func hasSessionGroupMember(pgid int, sessionID string) bool {
	if pgid <= 0 || sessionID == "" {
		return false
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	needle := sessionEnv(sessionID)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		_, pgrp, ok := readProcStat(pid)
		if !ok || pgrp != pgid {
			continue
		}
		if procHasEnv(pid, needle) {
			return true
		}
	}
	return false
}

func procHasEnv(pid int, exactEntry string) bool {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		return false
	}
	for _, item := range strings.Split(string(data), "\x00") {
		if item == exactEntry {
			return true
		}
	}
	return false
}

func terminateProcessGroup(pgid int, grace time.Duration) {
	if pgid <= 0 {
		return
	}
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if !isProcessGroupAlive(pgid) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	killDeadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(killDeadline) {
		if !isProcessGroupAlive(pgid) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func readLogTail(path string, maxBytes int) string {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return ""
	}
	if len(data) > maxBytes {
		data = data[len(data)-maxBytes:]
	}
	return strings.TrimSpace(string(data))
}

// ParsePort helper for tests and callers.
func ParsePort(s string) (int, error) {
	return strconv.Atoi(strings.TrimSpace(s))
}
