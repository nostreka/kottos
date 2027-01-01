package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nostreka/kottos/internal/profile"
	"github.com/nostreka/kottos/internal/redact"
	"github.com/nostreka/kottos/internal/sandbox"
)

// State represents the lifecycle state of a local Kottos session.
type State string

const (
	StateStarting State = "starting"
	StateRunning  State = "running"
	StateStopped  State = "stopped"
	StateClosed   State = "closed"
	StateExpired  State = "expired"
)

const (
	// DefaultMaxSlots is the default concurrency limit when neither CLI nor policy sets one.
	DefaultMaxSlots = 4
	// DefaultTTL is the default session lifetime when neither CLI, profile, nor policy sets one.
	DefaultTTL = 30 * time.Minute
)

var (
	ErrSessionNotFound   = errors.New("session not found")
	ErrRequestIDConflict = errors.New("request_id conflict")
	ErrInvalidOverlay    = errors.New("invalid overlay path")
	ErrStartFailed       = errors.New("failed to start environment")
	ErrBusy              = errors.New("all slots are busy")
	ErrSessionStarting   = errors.New("session is still starting")
	ErrInvalidOption     = errors.New("invalid option")
)

// Session is the persisted record for a local Kottos environment instance.
// While State is starting, PID, BootID and ProcessStartTicks identify the
// process that runs Open. Afterwards they identify the environment.
type Session struct {
	ID                string             `json:"id"`
	Slot              int                `json:"slot,omitempty"`
	State             State              `json:"state"`
	Owner             string             `json:"owner,omitempty"`
	ProfileName       string             `json:"profile_name"`
	ProfileVersion    int                `json:"profile_version"`
	ProfileChannel    string             `json:"profile_channel,omitempty"`
	ProfilePath       string             `json:"profile_path"`
	ImageID           string             `json:"image_id,omitempty"`
	WorkDir           string             `json:"work_dir,omitempty"`
	VolumeDir         string             `json:"volume_dir,omitempty"`
	Network           string             `json:"network,omitempty"`
	Overlay           string             `json:"overlay,omitempty"`
	RequestID         string             `json:"request_id"`
	CloseRequestID    string             `json:"close_request_id,omitempty"`
	PID               int                `json:"pid"`
	PGID              int                `json:"pgid"`
	BootID            string             `json:"boot_id,omitempty"`
	ProcessStartTicks uint64             `json:"process_start_ticks,omitempty"`
	Port              int                `json:"port,omitempty"`
	Endpoint          string             `json:"endpoint,omitempty"`
	LogPath           string             `json:"log_path"`
	TTLSeconds        int                `json:"ttl_seconds,omitempty"`
	ExpiresAt         *time.Time         `json:"expires_at,omitempty"`
	Limits            *profile.Resources `json:"limits,omitempty"`
	CreatedAt          time.Time          `json:"created_at"`
	UpdatedAt          time.Time          `json:"updated_at"`
	ClosedAt           *time.Time         `json:"closed_at,omitempty"`
	KottosVersion      string             `json:"kottos_version,omitempty"`
	ProfileSHA256      string             `json:"profile_sha256,omitempty"`
	OverlaySHA256      string             `json:"overlay_sha256,omitempty"`
	ArtifactsDir       string             `json:"artifacts_dir,omitempty"`
	ReadyAt            *time.Time         `json:"ready_at,omitempty"`
	Outcome            string             `json:"outcome,omitempty"`
	Summary            string             `json:"summary,omitempty"`
	EvidenceTTLSeconds    int                `json:"evidence_ttl_seconds,omitempty"`
	EvidenceTTLMS         int64              `json:"evidence_ttl_ms,omitempty"`
	MaxEvidenceTTLSeconds int                `json:"max_evidence_ttl_seconds,omitempty"`
	EvidenceExpiresAt     *time.Time         `json:"evidence_expires_at,omitempty"`
	EvidenceExpired       bool               `json:"evidence_expired,omitempty"`
	// Host and Tunnel are set for a session on another machine and never stored.
	Host   string `json:"host,omitempty"`
	Tunnel string `json:"tunnel,omitempty"`
}

// OpenOptions configures Manager.Open.
type OpenOptions struct {
	Profile *profile.Profile
	// Image is the stored image that holds Profile, as ResolveImage returned it.
	Image *Image
	// Policy is what the operator allows. Nil allows only the defaults.
	Policy        *sandbox.Policy
	Overlay       string
	RequestID     string
	Owner         string
	TTL           time.Duration
	MaxSlots      int
	EvidenceTTL   time.Duration
	KottosVersion string
	// PreferredPort is used for the endpoint when it is free.
	PreferredPort int
}

// CloseOptions configures Manager.CloseWithOptions.
type CloseOptions struct {
	RequestID   string
	Outcome     string
	Summary     string
	Artifacts   []string
	Screenshots []string
	EvidenceTTL time.Duration
	Policy      *sandbox.Policy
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
	StateDir    string
	rawStateDir string
	store       *store
}

// NewManager creates a Manager backed by SQLite inside stateDir.
func NewManager(stateDir string) (*Manager, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, errors.New("state directory must not be empty")
	}
	absDir, err := filepath.Abs(stateDir)
	if err != nil {
		return nil, fmt.Errorf("resolve state directory: %w", err)
	}
	for _, sub := range []string{"sessions", "volumes", "evidence", "images", "uploads", "caches"} {
		if err := os.MkdirAll(filepath.Join(absDir, sub), 0o755); err != nil {
			return nil, fmt.Errorf("create state directory: %w", err)
		}
	}
	realDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return nil, fmt.Errorf("resolve state directory symlinks: %w", err)
	}
	st, err := openStore(filepath.Join(realDir, "kottos.db"))
	if err != nil {
		return nil, err
	}
	mgr := &Manager{StateDir: realDir, rawStateDir: absDir, store: st}
	if err := mgr.importLegacySessions(); err != nil {
		_ = st.close()
		return nil, err
	}
	return mgr, nil
}

func (m *Manager) importLegacySessions() error {
	sessionsDir := filepath.Join(m.StateDir, "sessions")
	entries, err := os.ReadDir(sessionsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read legacy sessions directory: %w", err)
	}
	var legacy []Session
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(sessionsDir, entry.Name()))
		if err != nil {
			continue
		}
		var sess Session
		if err := json.Unmarshal(data, &sess); err != nil || strings.TrimSpace(sess.ID) == "" {
			continue
		}
		legacy = append(legacy, sess)
	}
	if len(legacy) == 0 {
		return nil
	}
	sort.Slice(legacy, func(i, j int) bool {
		if legacy[i].CreatedAt.Equal(legacy[j].CreatedAt) {
			return legacy[i].ID < legacy[j].ID
		}
		return legacy[i].CreatedAt.Before(legacy[j].CreatedAt)
	})
	return m.store.importLegacySessions(context.Background(), legacy, isSessionGroupOwned)
}

// CloseStore closes the underlying SQLite database connection.
func (m *Manager) CloseStore() error {
	if m == nil || m.store == nil {
		return nil
	}
	return m.store.close()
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

	owner, err := resolveOwner(opts.Owner)
	if err != nil {
		return nil, err
	}

	maxSlots, err := resolveMaxSlots(opts.MaxSlots, opts.Policy)
	if err != nil {
		return nil, err
	}

	ttl, err := resolveTTL(opts.TTL, opts.Profile, opts.Policy)
	if err != nil {
		return nil, err
	}

	evidenceTTL, err := resolveEvidenceTTL(opts.EvidenceTTL, opts.Policy)
	if err != nil {
		return nil, err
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

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	imageID := ""
	if opts.Image != nil {
		imageID = opts.Image.ID
	} else if real, err := filepath.EvalSymlinks(opts.Profile.SourcePath); err == nil && withinDir(real, m.store.imagesDir) {
		return nil, fmt.Errorf("%w: %s is in the image store, open it as <name>@<channel or id>", sandbox.ErrDenied, opts.Profile.SourcePath)
	}

	// Refuse boundary violations before creating any directory or reserving a slot.
	plan, err := sandbox.NewPlan(sandbox.Request{
		Profile:  opts.Profile,
		Policy:   opts.Policy,
		Overlay:  overlayAbs,
		StateDir: m.StateDir,
		// Every session of an image shares its files.
		ReadOnlyProject: opts.Image != nil,
	})
	if err != nil {
		if opts.Image != nil {
			// Say so when a cleanup has removed the image since it was resolved.
			if _, _, gone := m.ResolveImage(ctx, opts.Image.Name+"@"+imageID); gone != nil {
				return nil, gone
			}
		}
		return nil, err
	}

	sessionID, err := NewID("ses", 6)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	expiresAt := now.Add(ttl)
	ttlSeconds := int(math.Ceil(ttl.Seconds()))
	if ttlSeconds < 1 {
		ttlSeconds = 1
	}

	volumeDir := m.volumePath(sessionID)
	artifactsDir := m.artifactsPath(sessionID)
	logPath := m.logPath(sessionID)

	profileSHA256 := opts.Profile.SHA256
	if profileSHA256 == "" && opts.Profile.SourcePath != "" {
		profileSHA256, _ = hashFileSHA256(opts.Profile.SourcePath)
	}
	overlaySHA256 := ""
	if overlayAbs != "" {
		overlaySHA256 = hashPathSHA256(overlayAbs)
	}
	evidenceTTLSeconds := int(math.Ceil(evidenceTTL.Seconds()))
	if evidenceTTLSeconds < 1 {
		evidenceTTLSeconds = 1
	}
	evidenceTTLMS := evidenceTTL.Milliseconds()
	if evidenceTTLMS < 1 {
		evidenceTTLMS = 1
	}
	maxEvidenceTTLSeconds := 0
	if opts.Policy != nil && opts.Policy.MaxEvidenceTTLSeconds > 0 {
		maxEvidenceTTLSeconds = opts.Policy.MaxEvidenceTTLSeconds
	}

	var limits *profile.Resources
	if r := plan.Resources(); r != (profile.Resources{}) {
		rCopy := r
		limits = &rCopy
	}

	openerPID := os.Getpid()
	openerTicks, _, _ := readProcStat(openerPID)
	candidate := Session{
		ID:                    sessionID,
		State:                 StateStarting,
		Owner:                 owner,
		ProfileName:           opts.Profile.Name,
		ProfileVersion:        opts.Profile.Version,
		ProfileChannel:        opts.Profile.Channel,
		ProfilePath:           opts.Profile.SourcePath,
		ImageID:               imageID,
		WorkDir:               opts.Profile.ResolvedWorkdir,
		VolumeDir:             volumeDir,
		Network:               plan.Network(),
		Overlay:               overlayAbs,
		RequestID:             reqID,
		PID:                   openerPID,
		BootID:                readBootID(),
		LogPath:               logPath,
		TTLSeconds:            ttlSeconds,
		ExpiresAt:             &expiresAt,
		Limits:                limits,
		CreatedAt:             now,
		UpdatedAt:             now,
		KottosVersion:         opts.KottosVersion,
		ProfileSHA256:         profileSHA256,
		OverlaySHA256:         overlaySHA256,
		ArtifactsDir:          artifactsDir,
		EvidenceTTLSeconds:    evidenceTTLSeconds,
		EvidenceTTLMS:         evidenceTTLMS,
		MaxEvidenceTTLSeconds: maxEvidenceTTLSeconds,

		ProcessStartTicks: openerTicks,
	}

	res, err := m.reserve(ctx, candidate, maxSlots)
	if err != nil {
		return nil, err
	}
	if res.Reused {
		return &OpenResult{Session: res.Session, Reused: true}, nil
	}
	slot := res.Session.Slot

	releaseReservation := func() {
		_ = m.discardStart(sessionID)
	}

	if err := os.MkdirAll(volumeDir, 0o700); err != nil {
		releaseReservation()
		return nil, fmt.Errorf("%w: create volume directory: %v", ErrStartFailed, err)
	}
	if err := plan.AddVolume(volumeDir); err != nil {
		releaseReservation()
		return nil, err
	}
	if err := os.MkdirAll(artifactsDir, 0o700); err != nil {
		releaseReservation()
		return nil, fmt.Errorf("%w: create artifacts directory: %v", ErrStartFailed, err)
	}
	if err := plan.AddArtifacts(artifactsDir); err != nil {
		releaseReservation()
		return nil, err
	}
	if opts.Image != nil {
		if err := copyFile(opts.Profile.SourcePath, m.evidenceProfilePath(sessionID), 0o600); err != nil {
			releaseReservation()
			return nil, fmt.Errorf("%w: keep profile for evidence: %v", ErrStartFailed, err)
		}
	}
	secretLiterals := redact.ExtractSensitiveEnv(opts.Profile.Env)
	plan.SetRedactSecrets(secretLiterals)
	logRedactor := redact.New(secretLiterals...)

	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: opts.PreferredPort})
	if err != nil && opts.PreferredPort != 0 {
		listener, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	}
	if err != nil {
		releaseReservation()
		return nil, fmt.Errorf("%w: allocate port: %v", ErrStartFailed, err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port

	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		releaseReservation()
		return nil, fmt.Errorf("%w: create log file: %v", ErrStartFailed, err)
	}

	// Use one expiration deadline for both the sandbox init timer and the persisted session record.
	expiresAt = time.Now().UTC().Add(ttl)
	plan.SetDeadline(expiresAt)

	env := buildEnv(opts.Profile, port, overlayAbs, sessionID, volumeDir, artifactsDir, slot, owner)
	started, err := plan.Start(env, sessionEnv(sessionID), listener, logFile)
	if err != nil {
		_ = logFile.Close()
		releaseReservation()
		if errors.Is(err, sandbox.ErrUnavailable) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	_ = logFile.Close()

	pid, waitDone := started.PID, started.Ended
	pgid := pid
	bootID := readBootID()
	startTicks, _, _ := readProcStat(pid)

	// cleanup returns the end of the log, which is complete once all is stopped.
	cleanup := func() string {
		stopEnvironment(pgid)
		select {
		case <-waitDone:
		case <-time.After(1 * time.Second):
		}
		tail := logRedactor.Text(readLogTail(logPath, 512))
		releaseReservation()
		return tail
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
			tail := cleanup()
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
		// Brief grace window to catch immediate startup failures. Preparing the
		// sandbox takes longer on a busy machine and does not count.
		grace := make(chan struct{})
		go func() {
			<-started.Started
			time.Sleep(150 * time.Millisecond)
			close(grace)
		}()
		select {
		case err := <-waitDone:
			tail := cleanup()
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
		case <-grace:
		}
		endpoint = fmt.Sprintf("http://127.0.0.1:%d", port)
	}

	readyAt := time.Now().UTC()
	sess := res.Session
	sess.State = StateRunning
	sess.PID = pid
	sess.PGID = pgid
	sess.BootID = bootID
	sess.ProcessStartTicks = startTicks
	sess.Port = port
	sess.Endpoint = endpoint
	sess.ExpiresAt = &expiresAt
	sess.ReadyAt = &readyAt
	sess.UpdatedAt = readyAt

	saved, err := m.store.saveSession(sess, StateStarting)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("persist session: %w", err)
	}
	if !saved {
		cleanup()
		return nil, fmt.Errorf("%w: session %s was closed while it was starting", ErrStartFailed, sessionID)
	}

	return &OpenResult{Session: sess}, nil
}

// Get returns a single session by ID, reconciling liveness and TTL against the OS.
func (m *Manager) Get(id string) (*Session, error) {
	sess, err := m.store.getSession(id)
	if err != nil {
		return nil, err
	}
	reconciled, err := m.reconcile(*sess)
	if err != nil {
		return nil, err
	}
	return &reconciled, nil
}

// List returns sessions sorted newest-first. When includeClosed is false, closed and expired sessions are omitted.
func (m *Manager) List(includeClosed bool) ([]Session, error) {
	all, err := m.store.listSessions()
	if err != nil {
		return nil, err
	}

	sessions := make([]Session, 0, len(all))
	for _, sess := range all {
		reconciled, err := m.reconcile(sess)
		if errors.Is(err, ErrSessionNotFound) {
			continue
		}
		if errors.Is(err, errEvidenceCleanup) {
			// Leave EvidenceExpired=false so cleanup retries later; do not fail listing other sessions.
			reconciled = sess
		} else if err != nil {
			return nil, err
		}
		if !includeClosed && (reconciled.State == StateClosed || reconciled.State == StateExpired) {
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

// Close stops the session's process group, cleans up its volume, releases its slot, and marks the session closed.
func (m *Manager) Close(id string, requestID string) (*CloseResult, error) {
	return m.CloseWithOptions(id, CloseOptions{RequestID: requestID})
}

// CloseWithOptions closes a session while recording optional test outcome, summary,
// attached artifacts/screenshots, and post-close evidence retention.
func (m *Manager) CloseWithOptions(id string, opts CloseOptions) (*CloseResult, error) {
	outcome, err := NormalizeOutcome(opts.Outcome)
	if err != nil {
		return nil, err
	}
	defer m.removeUnusedUploads()

	for {
		stored, err := m.store.getSession(id)
		if err != nil {
			return nil, err
		}
		sess, abandoned, err := m.checkStart(*stored)
		if err != nil {
			return nil, err
		}

		from := sess.State
		now := time.Now().UTC()
		switch from {
		case StateClosed, StateExpired:
			m.removeVolume(sess.ID)
			sess, err = m.expireEvidenceIfDue(sess)
			if err != nil {
				return nil, err
			}
			return &CloseResult{Session: sess, AlreadyClosed: true}, nil
		case StateStarting:
			if !abandoned {
				return nil, fmt.Errorf("%w: session %s is still starting; retry close once startup finishes", ErrSessionStarting, sess.ID)
			}
		case StateRunning:
			// If the session already exceeded its TTL before close was called,
			// reconcile it first so ClosedAt and EvidenceExpiresAt count from ExpiresAt.
			if sess.ExpiresAt != nil && !now.Before(*sess.ExpiresAt) {
				reconciled, rerr := m.reconcile(sess)
				if rerr != nil {
					return nil, rerr
				}
				return &CloseResult{Session: reconciled, AlreadyClosed: true}, nil
			}
		case StateStopped:
			sess, err = m.expireEvidenceIfDue(sess)
			if err != nil {
				return nil, err
			}
		}

		var overrideEvidenceTTL time.Duration
		if opts.EvidenceTTL != 0 {
			effectivePolicy := opts.Policy
			if sess.MaxEvidenceTTLSeconds > 0 {
				pCopy := sandbox.Policy{Version: sandbox.PolicyVersion}
				if effectivePolicy != nil {
					pCopy = *effectivePolicy
				}
				if pCopy.MaxEvidenceTTLSeconds == 0 || sess.MaxEvidenceTTLSeconds < pCopy.MaxEvidenceTTLSeconds {
					pCopy.MaxEvidenceTTLSeconds = sess.MaxEvidenceTTLSeconds
				}
				effectivePolicy = &pCopy
			}
			overrideEvidenceTTL, err = resolveEvidenceTTL(opts.EvidenceTTL, effectivePolicy)
			if err != nil {
				return nil, err
			}
		}

		redactor, redactorOK := m.sessionRedactor(sess)

		if from == StateStarting {
			m.terminateAbandoned(sess)
			_ = removeFileIfExists(m.logPath(sess.ID))
			_ = m.removeEvidence(sess.ID)
			m.removeVolume(sess.ID)
			// The request never got its environment, so it may be repeated.
			sess.RequestID = "released_" + sess.ID
			sess.LogPath = ""
			sess.ArtifactsDir = ""
			sess.EvidenceExpired = true
			sess.PID, sess.BootID, sess.ProcessStartTicks = 0, "", 0
			sess.ClosedAt = &now
		} else {
			// Validate and copy attachments BEFORE terminating the process or removing
			// the volume so files inside KOTTOS_VOLUME can be attached safely and copy
			// errors leave the session state consistent. When the profile is missing or
			// modified (!redactorOK), skip text log artifacts instead of leaking unredacted text.
			var safeArtifacts []string
			for _, p := range opts.Artifacts {
				if !redactorOK && isTextArtifact(p) {
					continue
				}
				safeArtifacts = append(safeArtifacts, p)
			}
			var safeScreenshots []string
			for _, p := range opts.Screenshots {
				if !redactorOK && isTextArtifact(p) {
					continue
				}
				safeScreenshots = append(safeScreenshots, p)
			}
			if len(safeArtifacts) > 0 || len(safeScreenshots) > 0 {
				if sess.EvidenceExpired {
					return nil, fmt.Errorf("%w: evidence for session %s expired and was removed", ErrEvidenceExpired, sess.ID)
				}
				if err := m.validateAttachSources(sess.ID, safeArtifacts, redactorOK); err != nil {
					return nil, err
				}
				if err := m.validateAttachSources(sess.ID, safeScreenshots, redactorOK); err != nil {
					return nil, err
				}
				if len(safeArtifacts) > 0 {
					if _, err := m.attachFiles(sess.ID, safeArtifacts, ArtifactKindArtifact, redactor, redactorOK); err != nil {
						return nil, err
					}
				}
				if len(safeScreenshots) > 0 {
					if _, err := m.attachFiles(sess.ID, safeScreenshots, ArtifactKindScreenshot, redactor, redactorOK); err != nil {
						return nil, err
					}
				}
			}

			if from == StateRunning {
				terminateSession(sess)
				// Evidence is kept from the end of the environment on.
				now = time.Now().UTC()
			}
			m.removeVolume(sess.ID)

			if outcome != "" {
				sess.Outcome = outcome
			} else if sess.Outcome == "" {
				if from == StateStopped {
					sess.Outcome = OutcomeFailed
				} else {
					sess.Outcome = OutcomeUnknown
				}
			}
			if strings.TrimSpace(opts.Summary) != "" {
				if redactorOK {
					sess.Summary = redactor.Text(strings.TrimSpace(opts.Summary))
				} else {
					sess.Summary = redact.Placeholder
				}
			}

			if sess.ClosedAt == nil {
				sess.ClosedAt = &now
			}
			if !sess.EvidenceExpired {
				evTTL := overrideEvidenceTTL
				if evTTL == 0 {
					evTTL = sessionEvidenceTTL(sess)
				} else {
					evSecs := int(math.Ceil(evTTL.Seconds()))
					if evSecs < 1 {
						evSecs = 1
					}
					sess.EvidenceTTLSeconds = evSecs
					evMS := evTTL.Milliseconds()
					if evMS < 1 {
						evMS = 1
					}
					sess.EvidenceTTLMS = evMS
				}
				candidateExp := sess.ClosedAt.UTC().Add(evTTL)
				if sess.EvidenceExpiresAt == nil || candidateExp.Before(*sess.EvidenceExpiresAt) {
					sess.EvidenceExpiresAt = &candidateExp
				}
			}
		}

		sess.State = StateClosed
		sess.Slot = 0
		sess.UpdatedAt = now
		if strings.TrimSpace(opts.RequestID) != "" {
			sess.CloseRequestID = strings.TrimSpace(opts.RequestID)
		}
		saved, err := m.store.saveSession(sess, from)
		if err != nil {
			return nil, fmt.Errorf("persist closed session: %w", err)
		}
		if saved {
			sess, err = m.expireEvidenceIfDue(sess)
			if err != nil {
				return nil, err
			}
			return &CloseResult{Session: sess}, nil
		}
		// Another process ended the session meanwhile. Report what it recorded.
	}
}

// reserve claims a slot for candidate. When the same request is already being
// opened elsewhere, it waits for that result instead of starting a duplicate.
func (m *Manager) reserve(ctx context.Context, candidate Session, maxSlots int) (reserveResult, error) {
	for {
		// Reap expired, stopped or abandoned sessions so their slots are available.
		if err := m.reconcileAll(); err != nil {
			return reserveResult{}, err
		}
		res, err := m.store.reserveSlot(ctx, candidate, maxSlots)
		if !errors.Is(err, ErrSessionStarting) {
			return res, err
		}
		select {
		case <-ctx.Done():
			return reserveResult{}, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (m *Manager) reconcileAll() error {
	defer m.removeUnusedUploads()
	all, err := m.store.listSessions()
	if err != nil {
		return err
	}
	for _, sess := range all {
		if _, err := m.reconcile(sess); err != nil && !errors.Is(err, ErrSessionNotFound) && !errors.Is(err, errEvidenceCleanup) {
			return err
		}
	}
	return nil
}

// reconcile updates the record of s to what is true on this machine and returns
// it. A start whose opener is gone is undone like any other failed start, and
// reported as ErrSessionNotFound.
func (m *Manager) reconcile(s Session) (Session, error) {
	s, abandoned, err := m.checkStart(s)
	if err != nil {
		return s, err
	}
	if abandoned {
		m.terminateAbandoned(s)
		if err := m.discardStart(s.ID); err != nil {
			return s, fmt.Errorf("discard abandoned session %s: %w", s.ID, err)
		}
		return s, fmt.Errorf("%w: %q was interrupted while starting and has been cleaned up", ErrSessionNotFound, s.ID)
	}
	if s.State != StateRunning {
		return m.expireEvidenceIfDue(s)
	}

	now := time.Now().UTC()
	var endedAt time.Time
	switch {
	case s.ExpiresAt != nil && !now.Before(*s.ExpiresAt):
		terminateSession(s)
		s.State = StateExpired
		if s.Outcome == "" {
			s.Outcome = OutcomeExpired
		}
		endedAt = s.ExpiresAt.UTC()
		if endedAt.After(now) {
			endedAt = now
		}
		s.ClosedAt = &endedAt
	case !isSessionGroupOwned(s):
		s.State = StateStopped
		if s.Outcome == "" {
			s.Outcome = OutcomeFailed
		}
		endedAt = now
		s.ClosedAt = &endedAt
	default:
		return s, nil
	}
	if s.EvidenceExpiresAt == nil {
		evExp := endedAt.Add(sessionEvidenceTTL(s))
		s.EvidenceExpiresAt = &evExp
	}
	m.removeVolume(s.ID)
	s.Slot = 0
	s.UpdatedAt = now
	saved, err := m.store.saveSession(s, StateRunning)
	if err != nil {
		return s, fmt.Errorf("persist session %s: %w", s.ID, err)
	}
	if !saved {
		latest, err := m.store.getSession(s.ID)
		if err != nil {
			return s, err
		}
		return m.expireEvidenceIfDue(*latest)
	}
	m.removeUnusedUploads()
	return m.expireEvidenceIfDue(s)
}

func (m *Manager) expireEvidenceIfDue(s Session) (Session, error) {
	if s.EvidenceExpired {
		return s, nil
	}
	if s.State != StateClosed && s.State != StateExpired && s.State != StateStopped {
		return s, nil
	}
	now := time.Now().UTC()
	backfilled := false
	if s.EvidenceExpiresAt == nil {
		base := s.UpdatedAt.UTC()
		if s.ClosedAt != nil && !s.ClosedAt.IsZero() {
			base = s.ClosedAt.UTC()
		}
		if base.IsZero() {
			base = s.CreatedAt.UTC()
		}
		evExp := base.Add(sessionEvidenceTTL(s))
		s.EvidenceExpiresAt = &evExp
		backfilled = true
	}
	if now.Before(*s.EvidenceExpiresAt) {
		if backfilled {
			saved, err := m.store.saveSession(s, s.State)
			if err != nil {
				return s, fmt.Errorf("persist evidence deadline %s: %w", s.ID, err)
			}
			if !saved {
				latest, err := m.store.getSession(s.ID)
				if err != nil {
					return s, err
				}
				return *latest, nil
			}
		}
		return s, nil
	}
	// Only mark evidence expired once every file on disk is actually removed,
	// so transient removal failures are retried on the next access.
	if err := m.removeEvidence(s.ID); err != nil {
		return s, fmt.Errorf("%w: remove expired evidence directory %s: %v", errEvidenceCleanup, s.ID, err)
	}
	if err := removeFileIfExists(m.logPath(s.ID)); err != nil {
		return s, fmt.Errorf("%w: remove expired session log %s: %v", errEvidenceCleanup, s.ID, err)
	}
	from := s.State
	s.EvidenceExpired = true
	s.LogPath = ""
	s.ArtifactsDir = ""
	s.UpdatedAt = now
	saved, err := m.store.saveSession(s, from)
	if err != nil {
		return s, fmt.Errorf("persist expired evidence %s: %w", s.ID, err)
	}
	if !saved {
		latest, err := m.store.getSession(s.ID)
		if err != nil {
			return s, err
		}
		return *latest, nil
	}
	return s, nil
}

// checkStart reports whether s was abandoned: it is still starting, but the
// process that opened it is gone. It returns the current record, because an
// opener also exits right after it has recorded a successful start.
func (m *Manager) checkStart(s Session) (Session, bool, error) {
	if s.State != StateStarting || isOpenerAlive(s) {
		return s, false, nil
	}
	latest, err := m.store.getSession(s.ID)
	if err != nil {
		return s, false, err
	}
	return *latest, latest.State == StateStarting, nil
}

// discardStart removes what an unfinished start left. The record goes last, so
// that an interruption here can be recovered too.
func (m *Manager) discardStart(id string) error {
	m.removeVolume(id)
	_ = m.removeEvidence(id)
	_ = removeFileIfExists(m.logPath(id))
	defer m.removeUnusedUploads()
	return m.store.deleteStarting(id)
}

// removeVolume deletes the volume of a session. The path comes from this state
// directory and never from the record, which may have been copied from another.
func (m *Manager) removeVolume(id string) {
	_ = RemoveDirForce(m.volumePath(id))
}

func (m *Manager) logPath(id string) string {
	return filepath.Join(m.StateDir, "sessions", id+".log")
}

func (m *Manager) volumePath(id string) string {
	return filepath.Join(m.StateDir, "volumes", id)
}

func resolveOwner(requested string) (string, error) {
	owner := strings.TrimSpace(requested)
	if owner == "" {
		if u, err := user.Current(); err == nil && strings.TrimSpace(u.Username) != "" {
			owner = strings.TrimSpace(u.Username)
		} else if envUser := strings.TrimSpace(os.Getenv("USER")); envUser != "" {
			owner = envUser
		} else {
			owner = "local"
		}
	}
	if strings.ContainsAny(owner, "\x00\r\n") {
		return "", fmt.Errorf("%w: owner %q contains invalid characters", ErrInvalidOption, owner)
	}
	return owner, nil
}

func resolveMaxSlots(requested int, policy *sandbox.Policy) (int, error) {
	if requested < 0 {
		return 0, fmt.Errorf("%w: max_slots must be > 0", ErrInvalidOption)
	}
	policyMax := 0
	if policy != nil {
		policyMax = policy.MaxSlots
	}
	if policyMax > 0 && requested > policyMax {
		return 0, fmt.Errorf("%w: requested max_slots %d exceeds policy limit %d", sandbox.ErrDenied, requested, policyMax)
	}
	if requested > 0 {
		return requested, nil
	}
	if policyMax > 0 {
		return policyMax, nil
	}
	return DefaultMaxSlots, nil
}

func resolveTTL(requested time.Duration, p *profile.Profile, policy *sandbox.Policy) (time.Duration, error) {
	if requested < 0 || (requested > 0 && requested < time.Millisecond) {
		return 0, fmt.Errorf("%w: ttl must be at least 1ms", ErrInvalidOption)
	}
	ttl := requested
	if ttl == 0 && p != nil && p.TTLSeconds > 0 {
		ttl = time.Duration(p.TTLSeconds) * time.Second
	}
	if ttl == 0 && policy != nil && policy.DefaultTTLSeconds > 0 {
		ttl = time.Duration(policy.DefaultTTLSeconds) * time.Second
	}
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if policy != nil && policy.MaxTTLSeconds > 0 {
		maxTTL := time.Duration(policy.MaxTTLSeconds) * time.Second
		if ttl > maxTTL {
			return 0, fmt.Errorf("%w: requested TTL %s exceeds policy limit %s", sandbox.ErrDenied, ttl, maxTTL)
		}
	}
	return ttl, nil
}

func resolveEvidenceTTL(requested time.Duration, policy *sandbox.Policy) (time.Duration, error) {
	if requested < 0 || (requested > 0 && requested < time.Millisecond) {
		return 0, fmt.Errorf("%w: evidence_ttl must be at least 1ms", ErrInvalidOption)
	}
	ttl := requested
	if ttl == 0 && policy != nil && policy.DefaultEvidenceTTLSeconds > 0 {
		ttl = time.Duration(policy.DefaultEvidenceTTLSeconds) * time.Second
	}
	if ttl == 0 {
		ttl = DefaultEvidenceTTL
	}
	if policy != nil && policy.MaxEvidenceTTLSeconds > 0 {
		maxTTL := time.Duration(policy.MaxEvidenceTTLSeconds) * time.Second
		if ttl > maxTTL {
			return 0, fmt.Errorf("%w: requested evidence TTL %s exceeds policy limit %s", sandbox.ErrDenied, ttl, maxTTL)
		}
	}
	return ttl, nil
}

func sessionEvidenceTTL(sess Session) time.Duration {
	if sess.EvidenceTTLMS > 0 {
		return time.Duration(sess.EvidenceTTLMS) * time.Millisecond
	}
	if sess.EvidenceTTLSeconds > 0 {
		return time.Duration(sess.EvidenceTTLSeconds) * time.Second
	}
	return DefaultEvidenceTTL
}

// buildEnv returns the variables of the environment. Those of the caller stay
// out, because they often hold credentials.
func buildEnv(p *profile.Profile, port int, overlay, sessionID, volumeDir, artifactsDir string, slot int, owner string) []string {
	env := make([]string, 0, len(p.Env)+8)
	for k, v := range p.Env {
		env = append(env, k+"="+v)
	}
	sort.Strings(env)
	env = append(env,
		fmt.Sprintf("%s=%d", p.EffectivePortEnv(), port),
		sessionEnv(sessionID),
		"KOTTOS_PROFILE="+p.Name,
		"KOTTOS_VOLUME="+volumeDir,
		"KOTTOS_ARTIFACTS="+artifactsDir,
		"KOTTOS_SLOT="+strconv.Itoa(slot),
		"KOTTOS_OWNER="+owner,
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

// isOpenerAlive reports whether the process that is starting sess still runs.
func isOpenerAlive(sess Session) bool {
	if sess.BootID != readBootID() {
		return false
	}
	ticks, _, ok := readProcStat(sess.PID)
	return ok && ticks == sess.ProcessStartTicks
}

// procStatFields returns the fields of /proc/<pid>/stat from the state onward.
func procStatFields(pid int) []string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return nil
	}
	raw := string(data)
	closeParen := strings.LastIndexByte(raw, ')')
	if closeParen < 0 || closeParen+2 >= len(raw) {
		return nil
	}
	return strings.Fields(raw[closeParen+2:])
}

// readProcStat returns (starttimeTicks, pgrp, ok) for a non-zombie process in /proc.
func readProcStat(pid int) (uint64, int, bool) {
	if pid <= 0 {
		return 0, 0, false
	}
	fields := procStatFields(pid)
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

// terminateSession stops the environment of a running session.
func terminateSession(sess Session) {
	if !isSessionGroupOwned(sess) {
		return
	}
	pgid := sess.PGID
	if pgid <= 0 {
		pgid = sess.PID
	}
	stopEnvironment(pgid)
}

// terminateAbandoned stops the environment of an abandoned start, whose process
// was never recorded. Plan.Start gives it an OS session of its own, tags it with
// the session ID and connects its output to the log. Anyone can set the variable,
// so only the open log proves that a process belongs to the environment.
func (m *Manager) terminateAbandoned(sess Session) {
	if sess.BootID != "" && sess.BootID != readBootID() {
		return // Nothing survives a restart.
	}
	log, err := os.Stat(m.logPath(sess.ID))
	if err != nil {
		return // The log is created before the environment starts.
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || !procHasEnv(pid, sessionEnv(sess.ID)) || !procWritesTo(pid, log) {
			continue
		}
		fields := procStatFields(pid)
		if len(fields) < 4 || fields[2] != fields[3] {
			continue
		}
		if pgid, err := strconv.Atoi(fields[2]); err == nil {
			stopEnvironment(pgid)
		}
	}
}

// procWritesTo reports whether stdout or stderr of a process is the given file.
func procWritesTo(pid int, file fs.FileInfo) bool {
	for _, fd := range []int{1, 2} {
		if info, err := os.Stat(fmt.Sprintf("/proc/%d/fd/%d", pid, fd)); err == nil && os.SameFile(info, file) {
			return true
		}
	}
	return false
}

// stopEnvironment ends the environment whose supervising process leads the
// group pgid. Only the first process inside signals the command, because it knows
// whether a lease, a lost supervisor or another close has already done so.
func stopEnvironment(pgid int) {
	// The first process needs a moment to notice.
	grace := sandbox.StopGrace + 500*time.Millisecond
	if pgid <= 0 || !stopsWithSupervisor(pgid) {
		terminateProcessGroup(pgid, grace)
		return
	}
	// While the group exists, no other process can get this PID.
	_ = syscall.Kill(pgid, syscall.SIGKILL)
	killGroupAfter(pgid, grace)
}

// stopsWithSupervisor reports whether an environment ends when its supervisor
// does. Those that v0.2.0 and older started do not. They keep a bwrap process
// without a status descriptor in the group.
func stopsWithSupervisor(pgid int) bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if _, pgrp, ok := readProcStat(pid); !ok || pgrp != pgid {
			continue
		}
		data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		args := strings.Split(string(data), "\x00")
		if slices.Contains(args, sandbox.InitPath) && slices.Contains(args, "--args") && !slices.Contains(args, sandbox.StatusOption) {
			return false
		}
	}
	return true
}

// terminateProcessGroup asks every process of a group to end, and kills those
// that are left after grace.
func terminateProcessGroup(pgid int, grace time.Duration) {
	if pgid <= 0 {
		return
	}
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	killGroupAfter(pgid, grace)
}

func killGroupAfter(pgid int, grace time.Duration) {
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
