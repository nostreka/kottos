package session

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/nostreka/kottos/internal/profile"
	"github.com/nostreka/kottos/internal/redact"
)

const (
	// EvidenceReportVersion is the schema version of exported evidence reports.
	EvidenceReportVersion = 1

	// DefaultEvidenceTTL is the default retention window for session evidence after close.
	DefaultEvidenceTTL = 1 * time.Hour

	OutcomePassed   = "passed"
	OutcomeFailed   = "failed"
	OutcomeCanceled = "canceled"
	OutcomeExpired  = "expired"
	OutcomeUnknown  = "unknown"

	ArtifactKindArtifact   = "artifact"
	ArtifactKindScreenshot = "screenshot"
)

var (
	// ErrEvidenceExpired indicates the session's evidence retention window has elapsed and files were purged.
	ErrEvidenceExpired = errors.New("session evidence has expired")
	// ErrInvalidArtifact indicates an artifact or screenshot path could not be attached.
	ErrInvalidArtifact = errors.New("invalid artifact")
	// ErrRedactionUnavailable indicates the profile file is missing or modified so secret redaction cannot be verified.
	ErrRedactionUnavailable = errors.New("profile changed or missing; cannot verify secret redaction")
	// errEvidenceCleanup marks a non-fatal cleanup failure that should be retried without blocking unrelated sessions.
	errEvidenceCleanup = errors.New("evidence cleanup failed")
)

// EvidenceReport is the structured, secret-free summary of a session's execution.
type EvidenceReport struct {
	ReportVersion    int              `json:"report_version"`
	KottosVersion    string           `json:"kottos_version,omitempty"`
	SessionID        string           `json:"session_id"`
	State            State            `json:"state"`
	Outcome          string           `json:"outcome"`
	Summary          string           `json:"summary,omitempty"`
	RequestID        string           `json:"request_id"`
	CloseRequestID   string           `json:"close_request_id,omitempty"`
	Owner            string           `json:"owner,omitempty"`
	Slot             int              `json:"slot,omitempty"`
	Network          string           `json:"network,omitempty"`
	Profile          ProfileEvidence  `json:"profile"`
	Overlay          *OverlayEvidence `json:"overlay,omitempty"`
	Timings          TimingsEvidence  `json:"timings"`
	Log              LogEvidence      `json:"log"`
	Artifacts        []ArtifactInfo   `json:"artifacts"`
	ScreenshotsCount int              `json:"screenshots_count"`
	ArtifactsCount   int              `json:"artifacts_count"`
}

// ProfileEvidence identifies the profile input used to open the session.
type ProfileEvidence struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
	Channel string `json:"channel,omitempty"`
	Path    string `json:"path"`
	SHA256  string `json:"sha256,omitempty"`
	ImageID string `json:"image_id,omitempty"`
}

// OverlayEvidence identifies the overlay input attached to the session.
type OverlayEvidence struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256,omitempty"`
}

// TimingsEvidence records lifecycle timestamps and durations.
type TimingsEvidence struct {
	CreatedAt         time.Time  `json:"created_at"`
	ReadyAt           *time.Time `json:"ready_at,omitempty"`
	StartupMS         int64      `json:"startup_ms,omitempty"`
	ClosedAt          *time.Time `json:"closed_at,omitempty"`
	DurationMS        int64      `json:"duration_ms"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`
	EvidenceExpiresAt *time.Time `json:"evidence_expires_at,omitempty"`
}

// LogEvidence describes the redacted session log.
type LogEvidence struct {
	Path      string `json:"path,omitempty"`
	SizeBytes int64  `json:"size_bytes"`
	Lines     int    `json:"lines"`
	Redacted  bool   `json:"redacted"`
	Tail      string `json:"tail,omitempty"`
}

// ArtifactInfo describes an exported screenshot or artifact file.
type ArtifactInfo struct {
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	Path        string    `json:"path"`
	SizeBytes   int64     `json:"size_bytes"`
	SHA256      string    `json:"sha256"`
	ContentType string    `json:"content_type"`
	ModifiedAt  time.Time `json:"modified_at"`
}

// ExportResult describes a completed evidence bundle export.
type ExportResult struct {
	OutputPath string         `json:"output_path"`
	Format     string         `json:"format"`
	FilesCount int            `json:"files_count"`
	TotalBytes int64          `json:"total_bytes"`
	Report     EvidenceReport `json:"report"`
}

// NormalizeOutcome validates and normalizes a caller-supplied outcome string.
func NormalizeOutcome(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", nil
	case "pass", "passed", "ok", "success":
		return OutcomePassed, nil
	case "fail", "failed", "error":
		return OutcomeFailed, nil
	case "cancel", "canceled", "cancelled":
		return OutcomeCanceled, nil
	case "expired":
		return OutcomeExpired, nil
	case "unknown":
		return OutcomeUnknown, nil
	default:
		return "", fmt.Errorf("%w: invalid outcome %q (expected pass, fail, canceled, or unknown)", ErrInvalidOption, raw)
	}
}

// NormalizeArtifactKind validates an artifact kind ("artifact" or "screenshot").
func NormalizeArtifactKind(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", ArtifactKindArtifact:
		return ArtifactKindArtifact, nil
	case ArtifactKindScreenshot:
		return ArtifactKindScreenshot, nil
	default:
		return "", fmt.Errorf("%w: invalid artifact kind %q (expected artifact or screenshot)", ErrInvalidOption, raw)
	}
}

// Evidence returns the secret-free evidence report for a session.
func (m *Manager) Evidence(id string) (*EvidenceReport, error) {
	sess, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if sess.EvidenceExpired {
		return nil, fmt.Errorf("%w: evidence for session %s expired and was removed", ErrEvidenceExpired, sess.ID)
	}
	redactor, redactorOK := m.sessionRedactor(*sess)
	artifacts, err := m.scanArtifacts(sess.ID, redactor, redactorOK)
	if err != nil {
		return nil, err
	}
	return m.buildEvidenceReportWith(*sess, redactor, redactorOK, artifacts)
}

// EvidenceLogs returns the full redacted session log for a session.
func (m *Manager) EvidenceLogs(id string) (string, error) {
	sess, err := m.Get(id)
	if err != nil {
		return "", err
	}
	if sess.EvidenceExpired {
		return "", fmt.Errorf("%w: evidence for session %s expired and was removed", ErrEvidenceExpired, sess.ID)
	}
	redactor, _ := m.sessionRedactor(*sess)
	return m.readRedactedLogWith(*sess, redactor)
}

// AddArtifacts copies one or more files into the session's evidence artifacts directory.
func (m *Manager) AddArtifacts(id string, paths []string, kind string) ([]ArtifactInfo, error) {
	normKind, err := NormalizeArtifactKind(kind)
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("%w: at least one file path is required", ErrInvalidArtifact)
	}
	sess, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if sess.EvidenceExpired {
		return nil, fmt.Errorf("%w: evidence for session %s expired and was removed", ErrEvidenceExpired, sess.ID)
	}
	if sess.State == StateStarting {
		return nil, fmt.Errorf("%w: session %s is still starting", ErrSessionStarting, sess.ID)
	}
	redactor, redactorOK := m.sessionRedactor(*sess)
	if !redactorOK {
		for _, p := range paths {
			if isTextArtifact(p) {
				return nil, fmt.Errorf("%w: cannot attach text log artifact", ErrRedactionUnavailable)
			}
		}
	}
	return m.attachFiles(sess.ID, paths, normKind, redactor, redactorOK)
}

// ExportEvidence writes the complete evidence bundle (report.json, session.log,
// and artifacts/) to outPath as either a directory or a .tar.gz archive.
func (m *Manager) ExportEvidence(id string, outPath string) (*ExportResult, error) {
	outPath = strings.TrimSpace(outPath)
	if outPath == "" {
		return nil, fmt.Errorf("%w: export output path is required", ErrInvalidOption)
	}
	absOut, err := filepath.Abs(outPath)
	if err != nil {
		return nil, fmt.Errorf("resolve export path: %w", err)
	}

	sess, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if sess.EvidenceExpired {
		return nil, fmt.Errorf("%w: evidence for session %s expired and was removed", ErrEvidenceExpired, sess.ID)
	}

	// Resolve redactor ONCE from a single profile read and reuse it across log,
	// artifact discovery, artifact export, and report generation.
	redactor, redactorOK := m.sessionRedactor(*sess)
	logText, err := m.readRedactedLogWith(*sess, redactor)
	if err != nil {
		return nil, err
	}
	entries, err := m.listArtifactEntries(sess.ID, redactor, redactorOK)
	if err != nil {
		return nil, err
	}

	if IsArchivePath(absOut) {
		files, totalBytes, report, err := m.exportTarGz(*sess, absOut, []byte(logText), entries, redactor, redactorOK)
		if err != nil {
			return nil, err
		}
		return &ExportResult{
			OutputPath: absOut,
			Format:     "tar.gz",
			FilesCount: files,
			TotalBytes: totalBytes,
			Report:     *report,
		}, nil
	}

	files, totalBytes, report, err := m.exportDir(*sess, absOut, []byte(logText), entries, redactor, redactorOK)
	if err != nil {
		return nil, err
	}
	return &ExportResult{
		OutputPath: absOut,
		Format:     "dir",
		FilesCount: files,
		TotalBytes: totalBytes,
		Report:     *report,
	}, nil
}

// IsArchivePath reports whether an export to path is an archive or a directory.
func IsArchivePath(path string) bool {
	lower := strings.ToLower(path)
	return strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz")
}

// sessionRedactor reads the profile file once, verifies its SHA-256 against
// sess.ProfileSHA256, and parses that exact same buffer to extract sensitive
// env literals (without storing plaintext secrets in SQLite).
func (m *Manager) sessionRedactor(sess Session) (*redact.Redactor, bool) {
	if strings.TrimSpace(sess.ProfilePath) == "" || strings.TrimSpace(sess.ProfileSHA256) == "" {
		return redact.New(), false
	}
	path := sess.ProfilePath
	if sess.ImageID != "" {
		path = m.evidenceProfilePath(sess.ID)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return redact.New(), false
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != sess.ProfileSHA256 {
		return redact.New(), false
	}
	p, err := profile.Parse(data)
	if err != nil {
		return redact.New(), false
	}
	return redact.New(redact.ExtractSensitiveEnv(p.Env)...), true
}

func (m *Manager) buildEvidenceReportWith(sess Session, redactor *redact.Redactor, redactorOK bool, artifacts []ArtifactInfo) (*EvidenceReport, error) {
	logText, err := m.readRedactedLogWith(sess, redactor)
	if err != nil {
		return nil, err
	}
	return buildEvidenceReportFromData(sess, redactor, redactorOK, logText, artifacts), nil
}

func buildEvidenceReportFromData(sess Session, redactor *redact.Redactor, redactorOK bool, logText string, artifacts []ArtifactInfo) *EvidenceReport {
	lines := 0
	if logText != "" {
		lines = strings.Count(logText, "\n")
		if !strings.HasSuffix(logText, "\n") {
			lines++
		}
	}
	tail := logText
	if len(tail) > 2048 {
		tail = tail[len(tail)-2048:]
	}
	tail = strings.TrimSpace(tail)

	if artifacts == nil {
		artifacts = []ArtifactInfo{}
	}
	screenshotsCount := 0
	for _, a := range artifacts {
		if a.Kind == ArtifactKindScreenshot {
			screenshotsCount++
		}
	}

	endTime := time.Now().UTC()
	if sess.ClosedAt != nil {
		endTime = sess.ClosedAt.UTC()
	}
	durationMS := endTime.Sub(sess.CreatedAt).Milliseconds()
	if durationMS < 0 {
		durationMS = 0
	}
	var startupMS int64
	if sess.ReadyAt != nil {
		startupMS = sess.ReadyAt.Sub(sess.CreatedAt).Milliseconds()
		if startupMS < 0 {
			startupMS = 0
		}
	}

	outcome := sess.Outcome
	if outcome == "" {
		switch sess.State {
		case StateExpired:
			outcome = OutcomeExpired
		case StateStopped:
			outcome = OutcomeFailed
		default:
			outcome = OutcomeUnknown
		}
	}

	var overlay *OverlayEvidence
	if sess.Overlay != "" {
		overlay = &OverlayEvidence{
			Path:   sess.Overlay,
			SHA256: sess.OverlaySHA256,
		}
	}

	summary := ""
	if sess.Summary != "" {
		if redactorOK {
			summary = redactor.Text(sess.Summary)
		} else {
			summary = redact.Placeholder
		}
	}

	return &EvidenceReport{
		ReportVersion:  EvidenceReportVersion,
		KottosVersion:  sess.KottosVersion,
		SessionID:      sess.ID,
		State:          sess.State,
		Outcome:        outcome,
		Summary:        summary,
		RequestID:      sess.RequestID,
		CloseRequestID: sess.CloseRequestID,
		Owner:          sess.Owner,
		Slot:           sess.Slot,
		Network:        sess.Network,
		Profile: ProfileEvidence{
			Name:    sess.ProfileName,
			Version: sess.ProfileVersion,
			Channel: sess.ProfileChannel,
			Path:    sess.ProfilePath,
			SHA256:  sess.ProfileSHA256,
			ImageID: sess.ImageID,
		},
		Overlay: overlay,
		Timings: TimingsEvidence{
			CreatedAt:         sess.CreatedAt.UTC(),
			ReadyAt:           sess.ReadyAt,
			StartupMS:         startupMS,
			ClosedAt:          sess.ClosedAt,
			DurationMS:        durationMS,
			ExpiresAt:         sess.ExpiresAt,
			EvidenceExpiresAt: sess.EvidenceExpiresAt,
		},
		Log: LogEvidence{
			Path:      sess.LogPath,
			SizeBytes: int64(len(logText)),
			Lines:     lines,
			Redacted:  true,
			Tail:      tail,
		},
		Artifacts:        artifacts,
		ScreenshotsCount: screenshotsCount,
		ArtifactsCount:   len(artifacts),
	}
}

func (m *Manager) readRedactedLogWith(sess Session, redactor *redact.Redactor) (string, error) {
	data, err := os.ReadFile(m.logPath(sess.ID))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("read session log: %w", err)
	}
	if redactor == nil {
		redactor = redact.New()
	}
	return redactor.Text(string(data)), nil
}

func withinDir(path, root string) bool {
	return path == root || strings.HasPrefix(path, root+string(filepath.Separator))
}

// matchSandboxRoot checks whether abs enters the session's volume or evidence
// directory — including via a symlinked StateDir or any ancestor symlink —
// BEFORE expanding any path elements controlled by the sandbox.
func (m *Manager) matchSandboxRoot(id, abs string) (sandboxRoot, rel string, ok bool) {
	realRoots := []string{m.volumePath(id), m.evidenceDir(id)}

	// 1. Direct match against real roots and rawStateDir alias roots.
	for _, realRoot := range realRoots {
		if withinDir(abs, realRoot) {
			if r, err := filepath.Rel(realRoot, abs); err == nil {
				return realRoot, r, true
			}
		}
	}
	if m.rawStateDir != "" && m.rawStateDir != m.StateDir {
		aliasPairs := []struct{ alias, real string }{
			{filepath.Join(m.rawStateDir, "volumes", id), m.volumePath(id)},
			{filepath.Join(m.rawStateDir, "evidence", id), m.evidenceDir(id)},
		}
		for _, pair := range aliasPairs {
			if withinDir(abs, pair.alias) {
				if r, err := filepath.Rel(pair.alias, abs); err == nil {
					return pair.real, r, true
				}
			}
		}
	}

	// 2. Walk ancestor directories from shallowest to deepest so any external
	// symlink pointing to a session root is caught before sandbox-owned
	// subdirectories below it are evaluated.
	parts := strings.Split(abs, string(filepath.Separator))
	prefix := ""
	for i := 1; i < len(parts); i++ {
		prefix += string(filepath.Separator) + parts[i]
		resolved, err := filepath.EvalSymlinks(prefix)
		if err != nil {
			break
		}
		for _, realRoot := range realRoots {
			if resolved == realRoot {
				relParts := parts[i+1:]
				if len(relParts) == 0 {
					return realRoot, ".", true
				}
				return realRoot, filepath.Join(relParts...), true
			}
		}
	}
	return "", "", false
}

// openSourceFile opens a file to attach as an artifact. If the path enters
// the session's writable volume or evidence directory (even via a symlinked
// StateDir or intermediate symlinked subdirectory), it opens the remaining
// relative path through os.Root with O_NONBLOCK and verifies on the open
// descriptor that it is a regular file, eliminating TOCTOU races.
func artifactAttachError(redactorOK bool, path string, cause error, detail string) error {
	if !redactorOK {
		switch {
		case errors.Is(cause, os.ErrNotExist):
			return fmt.Errorf("%w: artifact file not found", ErrInvalidArtifact)
		case errors.Is(cause, os.ErrPermission):
			return fmt.Errorf("%w: artifact file permission denied", ErrInvalidArtifact)
		case detail != "":
			return fmt.Errorf("%w: %s", ErrInvalidArtifact, detail)
		default:
			return fmt.Errorf("%w: artifact could not be read", ErrInvalidArtifact)
		}
	}
	if detail != "" {
		return fmt.Errorf("%w: %s %s", ErrInvalidArtifact, path, detail)
	}
	return fmt.Errorf("%w: %s: %v", ErrInvalidArtifact, path, cause)
}

func (m *Manager) openSourceFile(id, path string, redactorOK bool) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, artifactAttachError(redactorOK, path, err, "")
	}

	if sandboxRoot, rel, ok := m.matchSandboxRoot(id, abs); ok {
		if rel == "" || rel == "." || strings.HasPrefix(rel, "..") {
			return nil, artifactAttachError(redactorOK, path, nil, "resolves outside session directory")
		}
		srcRoot, err := os.OpenRoot(sandboxRoot)
		if err != nil {
			return nil, artifactAttachError(redactorOK, path, err, "")
		}
		f, err := srcRoot.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		_ = srcRoot.Close()
		if err != nil {
			return nil, artifactAttachError(redactorOK, path, err, "")
		}
		info, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, artifactAttachError(redactorOK, path, err, "")
		}
		if !info.Mode().IsRegular() {
			_ = f.Close()
			return nil, artifactAttachError(redactorOK, path, nil, "is not a regular file")
		}
		return f, nil
	}

	f, err := os.OpenFile(abs, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, artifactAttachError(redactorOK, path, err, "")
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, artifactAttachError(redactorOK, path, err, "")
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, artifactAttachError(redactorOK, path, nil, "is not a regular file")
	}
	return f, nil
}

func (m *Manager) validateAttachSources(id string, paths []string, redactorOK bool) error {
	for _, p := range paths {
		f, err := m.openSourceFile(id, p, redactorOK)
		if err != nil {
			return err
		}
		_ = f.Close()
	}
	return nil
}

func (m *Manager) attachFiles(id string, paths []string, kind string, redactor *redact.Redactor, redactorOK bool) ([]ArtifactInfo, error) {
	// Open all sources atomically upfront so a live sandbox cannot swap a file
	// for a symlink or FIFO between validation and copy.
	sources := make([]*os.File, 0, len(paths))
	closeSources := func() {
		for _, f := range sources {
			if f != nil {
				_ = f.Close()
			}
		}
	}
	defer closeSources()

	for _, p := range paths {
		if !redactorOK && isTextArtifact(p) {
			return nil, fmt.Errorf("%w: cannot attach text log artifact", ErrRedactionUnavailable)
		}
		f, err := m.openSourceFile(id, p, redactorOK)
		if err != nil {
			return nil, err
		}
		sources = append(sources, f)
	}

	baseDir := m.artifactsPath(id)
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return nil, fmt.Errorf("create artifacts directory: %w", err)
	}
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return nil, fmt.Errorf("open artifacts root: %w", err)
	}
	defer root.Close()

	subDir := ""
	if kind == ArtifactKindScreenshot {
		subDir = "screenshots"
		if info, err := root.Lstat(subDir); err == nil {
			if !info.IsDir() {
				return nil, fmt.Errorf("%w: screenshots path in artifacts is not a directory", ErrInvalidArtifact)
			}
		} else if errors.Is(err, os.ErrNotExist) {
			if err := root.Mkdir(subDir, 0o700); err != nil {
				return nil, fmt.Errorf("create screenshots directory: %w", err)
			}
		} else {
			return nil, fmt.Errorf("stat screenshots directory: %w", err)
		}
	}

	added := make([]ArtifactInfo, 0, len(paths))
	for i, src := range paths {
		name := filepath.Base(src)
		if name == "" || name == "." || name == ".." {
			return nil, artifactAttachError(redactorOK, src, nil, "invalid filename")
		}
		if redactorOK {
			if redactor != nil && redactor.Text(name) != name {
				return nil, fmt.Errorf("%w: artifact filename contains a secret and was rejected", ErrInvalidArtifact)
			}
		} else {
			// When profile integrity cannot be verified, store under a neutral
			// filename with only a known safe extension so original names cannot leak secrets.
			ext := safeArtifactExtension(strings.ToLower(filepath.Ext(name)))
			if kind == ArtifactKindScreenshot || classifyArtifact(name, strings.ToLower(filepath.Ext(name))) == ArtifactKindScreenshot {
				name = "screenshot" + ext
			} else {
				name = "artifact" + ext
			}
		}
		rel, outFile, err := createUniqueInRoot(root, subDir, name)
		if err != nil {
			if !redactorOK {
				return nil, fmt.Errorf("%w: could not create artifact file", ErrInvalidArtifact)
			}
			return nil, fmt.Errorf("create artifact %s: %w", src, err)
		}
		if err := copyReaderToWriter(sources[i], src, outFile, redactor); err != nil {
			_ = outFile.Close()
			_ = root.Remove(rel)
			if !redactorOK {
				return nil, fmt.Errorf("%w: could not copy artifact file", ErrInvalidArtifact)
			}
			return nil, fmt.Errorf("copy artifact %s: %w", src, err)
		}
		if err := outFile.Close(); err != nil {
			_ = root.Remove(rel)
			if !redactorOK {
				return nil, fmt.Errorf("%w: could not finalize artifact file", ErrInvalidArtifact)
			}
			return nil, fmt.Errorf("close artifact %s: %w", src, err)
		}
		art, ok, err := statArtifactInRoot(root, rel, rel, redactor)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("%w: artifact %s is no longer a regular file", ErrInvalidArtifact, rel)
		}
		added = append(added, art)
	}
	return added, nil
}

// createUniqueInRoot atomically creates a new file inside root using O_CREATE|O_EXCL
// so a symlink planted by the sandbox can never redirect host writes.
func createUniqueInRoot(root *os.Root, subDir, name string) (string, *os.File, error) {
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 0; i < 10000; i++ {
		candidate := name
		if i > 0 {
			candidate = fmt.Sprintf("%s-%d%s", stem, i, ext)
		}
		rel := candidate
		if subDir != "" {
			rel = subDir + "/" + candidate
		}
		if _, err := root.Lstat(rel); err == nil {
			continue
		}
		f, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		return rel, f, nil
	}
	return "", nil, fmt.Errorf("%w: could not allocate unique filename for %q", ErrInvalidArtifact, name)
}

// artifactEntry maps an on-disk relative path inside artifactsDir to the
// logical relative path exposed in reports and exports. When profile integrity
// cannot be verified (redactorOK == false), exportRel is neutralized so
// original filenames and directories cannot leak profile secret literals.
type artifactEntry struct {
	diskRel   string
	exportRel string
}

func safeArtifactExtension(ext string) string {
	switch ext {
	case ".png", ".jpg", ".jpeg", ".webp", ".gif",
		".json", ".zip", ".html", ".xml", ".csv",
		".pdf", ".bin", ".tar", ".gz", ".tgz",
		".svg", ".mp4", ".webm":
		return ext
	default:
		return ""
	}
}

func (m *Manager) listArtifactEntries(id string, redactor *redact.Redactor, redactorOK bool) ([]artifactEntry, error) {
	baseDir := m.artifactsPath(id)
	if _, err := os.Stat(baseDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []artifactEntry{}, nil
		}
		return nil, fmt.Errorf("stat artifacts directory: %w", err)
	}
	if redactor == nil {
		redactor = redact.New()
	}

	var diskPaths []string
	err := filepath.WalkDir(baseDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if !redactorOK && isTextArtifact(path) {
			return nil
		}
		rel, err := filepath.Rel(baseDir, path)
		if err != nil {
			return err
		}
		slashRel := filepath.ToSlash(rel)
		if redactorOK && redactor.Text(slashRel) != slashRel {
			// Omit paths whose name or directory contains a detected secret.
			return nil
		}
		diskPaths = append(diskPaths, slashRel)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan artifacts: %w", err)
	}
	sort.Strings(diskPaths)

	entries := make([]artifactEntry, 0, len(diskPaths))
	shotIdx := 0
	artIdx := 0
	for _, diskRel := range diskPaths {
		exportRel := diskRel
		if !redactorOK {
			ext := strings.ToLower(filepath.Ext(diskRel))
			safeExt := safeArtifactExtension(ext)
			if classifyArtifact(diskRel, ext) == ArtifactKindScreenshot {
				shotIdx++
				exportRel = fmt.Sprintf("screenshots/screenshot-%d%s", shotIdx, safeExt)
			} else {
				artIdx++
				exportRel = fmt.Sprintf("artifact-%d%s", artIdx, safeExt)
			}
		}
		entries = append(entries, artifactEntry{diskRel: diskRel, exportRel: exportRel})
	}
	return entries, nil
}

func (m *Manager) scanArtifacts(id string, redactor *redact.Redactor, redactorOK bool) ([]ArtifactInfo, error) {
	entries, err := m.listArtifactEntries(id, redactor, redactorOK)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return []ArtifactInfo{}, nil
	}
	root, err := os.OpenRoot(m.artifactsPath(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []ArtifactInfo{}, nil
		}
		return nil, fmt.Errorf("open artifacts root: %w", err)
	}
	defer root.Close()

	artifacts := make([]ArtifactInfo, 0, len(entries))
	for _, e := range entries {
		art, ok, err := statArtifactInRoot(root, e.diskRel, e.exportRel, redactor)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		artifacts = append(artifacts, art)
	}
	return artifacts, nil
}

// isSkippableRootOpenErr reports errors that indicate an entry disappeared,
// was replaced by a symlink escaping os.Root, or is not a regular file —
// as opposed to real I/O or permission errors (EACCES, EIO) which must be propagated.
func isSkippableRootOpenErr(err error) bool {
	if errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, syscall.ELOOP) ||
		errors.Is(err, syscall.EXDEV) ||
		errors.Is(err, syscall.ENOTDIR) ||
		errors.Is(err, syscall.EISDIR) {
		return true
	}
	// os.Root returns an error containing "escapes from parent" for symlink escapes.
	return strings.Contains(err.Error(), "escapes from parent")
}

// openArtifactInRoot safely opens rel inside root with O_NONBLOCK and verifies
// on the open descriptor that it is a regular file. Real I/O and permission
// errors are returned rather than silently skipped.
func openArtifactInRoot(root *os.Root, rel string) (*os.File, fs.FileInfo, error) {
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		if isSkippableRootOpenErr(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, nil
	}
	return f, info, nil
}

func artifactInfoFromStats(relPath string, size int64, sha string, modTime time.Time) ArtifactInfo {
	ext := strings.ToLower(filepath.Ext(relPath))
	ct := mime.TypeByExtension(ext)
	if ct == "" {
		ct = "application/octet-stream"
	}
	return ArtifactInfo{
		Name:        filepath.Base(relPath),
		Kind:        classifyArtifact(relPath, ext),
		Path:        relPath,
		SizeBytes:   size,
		SHA256:      sha,
		ContentType: ct,
		ModifiedAt:  modTime.UTC(),
	}
}

func statArtifactInRoot(root *os.Root, diskRel, exportRel string, redactor *redact.Redactor) (ArtifactInfo, bool, error) {
	f, info, err := openArtifactInRoot(root, diskRel)
	if err != nil {
		return ArtifactInfo{}, false, err
	}
	if f == nil {
		return ArtifactInfo{}, false, nil
	}
	defer f.Close()

	var (
		size int64
		sum  string
	)
	if isTextArtifact(diskRel) {
		data, err := io.ReadAll(f)
		if err != nil {
			return ArtifactInfo{}, false, err
		}
		if redactor == nil {
			redactor = redact.New()
		}
		clean := []byte(redactor.Text(string(data)))
		size = int64(len(clean))
		digest := sha256.Sum256(clean)
		sum = hex.EncodeToString(digest[:])
	} else {
		h := sha256.New()
		n, err := io.Copy(h, f)
		if err != nil {
			return ArtifactInfo{}, false, err
		}
		size = n
		sum = hex.EncodeToString(h.Sum(nil))
	}
	return artifactInfoFromStats(exportRel, size, sum, info.ModTime()), true, nil
}

func classifyArtifact(relPath, ext string) string {
	if strings.HasPrefix(relPath, "screenshots/") {
		return ArtifactKindScreenshot
	}
	switch ext {
	case ".png", ".jpg", ".jpeg", ".webp", ".gif":
		return ArtifactKindScreenshot
	default:
		return ArtifactKindArtifact
	}
}

func isTextArtifact(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".log", ".txt":
		return true
	default:
		return false
	}
}

func copyReaderToWriter(src io.Reader, name string, dst io.Writer, redactor *redact.Redactor) error {
	_, _, err := copyAndHashReaderToWriter(src, name, dst, redactor)
	return err
}

func copyAndHashReaderToWriter(src io.Reader, name string, dst io.Writer, redactor *redact.Redactor) (int64, string, error) {
	if isTextArtifact(name) {
		data, err := io.ReadAll(src)
		if err != nil {
			return 0, "", err
		}
		if redactor == nil {
			redactor = redact.New()
		}
		clean := []byte(redactor.Text(string(data)))
		if _, err := dst.Write(clean); err != nil {
			return 0, "", err
		}
		digest := sha256.Sum256(clean)
		return int64(len(clean)), hex.EncodeToString(digest[:]), nil
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), src)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func (m *Manager) exportDir(sess Session, outDir string, logBytes []byte, entries []artifactEntry, redactor *redact.Redactor, redactorOK bool) (int, int64, *EvidenceReport, error) {
	if info, err := os.Stat(outDir); err == nil {
		if !info.IsDir() {
			return 0, 0, nil, fmt.Errorf("%w: export path %s already exists and is not a directory", ErrInvalidOption, outDir)
		}
		dirEntries, err := os.ReadDir(outDir)
		if err != nil {
			return 0, 0, nil, fmt.Errorf("read export directory: %w", err)
		}
		if len(dirEntries) > 0 {
			return 0, 0, nil, fmt.Errorf("%w: export directory %s is not empty", ErrInvalidOption, outDir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, 0, nil, fmt.Errorf("stat export directory: %w", err)
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return 0, 0, nil, fmt.Errorf("create export directory: %w", err)
	}

	exportedArtifacts := make([]ArtifactInfo, 0, len(entries))
	files := 0
	var total int64

	if len(entries) > 0 {
		root, err := os.OpenRoot(m.artifactsPath(sess.ID))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, 0, nil, fmt.Errorf("open artifacts root: %w", err)
		}
		if root != nil {
			defer root.Close()
			for _, e := range entries {
				srcFile, info, err := openArtifactInRoot(root, e.diskRel)
				if err != nil {
					return 0, 0, nil, fmt.Errorf("open artifact %s: %w", e.exportRel, err)
				}
				if srcFile == nil {
					continue
				}
				dst := filepath.Join(outDir, "artifacts", filepath.FromSlash(e.exportRel))
				if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
					_ = srcFile.Close()
					return 0, 0, nil, fmt.Errorf("create artifact export directory: %w", err)
				}
				outFile, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
				if err != nil {
					_ = srcFile.Close()
					return 0, 0, nil, fmt.Errorf("create exported artifact %s: %w", e.exportRel, err)
				}
				n, sha, copyErr := copyAndHashReaderToWriter(srcFile, e.diskRel, outFile, redactor)
				closeErr := outFile.Close()
				_ = srcFile.Close()
				if copyErr != nil {
					return 0, 0, nil, fmt.Errorf("export artifact %s: %w", e.exportRel, copyErr)
				}
				if closeErr != nil {
					return 0, 0, nil, fmt.Errorf("close exported artifact %s: %w", e.exportRel, closeErr)
				}
				exportedArtifacts = append(exportedArtifacts, artifactInfoFromStats(e.exportRel, n, sha, info.ModTime()))
				total += n
				files++
			}
		}
	}

	report := buildEvidenceReportFromData(sess, redactor, redactorOK, string(logBytes), exportedArtifacts)
	reportJSON, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return 0, 0, nil, fmt.Errorf("encode evidence report: %w", err)
	}
	reportJSON = append(reportJSON, '\n')

	if err := os.WriteFile(filepath.Join(outDir, "report.json"), reportJSON, 0o644); err != nil {
		return 0, 0, nil, fmt.Errorf("write report.json: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "session.log"), logBytes, 0o644); err != nil {
		return 0, 0, nil, fmt.Errorf("write session.log: %w", err)
	}
	files += 2
	total += int64(len(reportJSON) + len(logBytes))
	return files, total, report, nil
}

func (m *Manager) exportTarGz(sess Session, outFile string, logBytes []byte, entries []artifactEntry, redactor *redact.Redactor, redactorOK bool) (int, int64, *EvidenceReport, error) {
	if err := os.MkdirAll(filepath.Dir(outFile), 0o755); err != nil {
		return 0, 0, nil, fmt.Errorf("create archive parent directory: %w", err)
	}
	f, err := os.OpenFile(outFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("create archive: %w", err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)

	now := time.Now().UTC()
	writeBytes := func(name string, data []byte) error {
		hdr := &tar.Header{
			Name:    name,
			Mode:    0o644,
			Size:    int64(len(data)),
			ModTime: now,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	cleanupOnErr := func(err error) (int, int64, *EvidenceReport, error) {
		_ = tw.Close()
		_ = gw.Close()
		_ = f.Close()
		_ = os.Remove(outFile)
		return 0, 0, nil, err
	}

	if redactor == nil {
		redactor = redact.New()
	}
	exportedArtifacts := make([]ArtifactInfo, 0, len(entries))
	files := 0
	var total int64

	if len(entries) > 0 {
		root, err := os.OpenRoot(m.artifactsPath(sess.ID))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return cleanupOnErr(fmt.Errorf("open artifacts root: %w", err))
		}
		if root != nil {
			defer root.Close()
			for _, e := range entries {
				srcFile, info, err := openArtifactInRoot(root, e.diskRel)
				if err != nil {
					return cleanupOnErr(fmt.Errorf("open artifact %s: %w", e.exportRel, err))
				}
				if srcFile == nil {
					continue
				}
				data, err := io.ReadAll(srcFile)
				_ = srcFile.Close()
				if err != nil {
					return cleanupOnErr(fmt.Errorf("read artifact %s: %w", e.exportRel, err))
				}
				if isTextArtifact(e.diskRel) {
					data = []byte(redactor.Text(string(data)))
				}
				if err := writeBytes("artifacts/"+e.exportRel, data); err != nil {
					return cleanupOnErr(fmt.Errorf("write artifact %s to archive: %w", e.exportRel, err))
				}
				digest := sha256.Sum256(data)
				exportedArtifacts = append(exportedArtifacts, artifactInfoFromStats(e.exportRel, int64(len(data)), hex.EncodeToString(digest[:]), info.ModTime()))
				files++
				total += int64(len(data))
			}
		}
	}

	report := buildEvidenceReportFromData(sess, redactor, redactorOK, string(logBytes), exportedArtifacts)
	reportJSON, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return cleanupOnErr(fmt.Errorf("encode evidence report: %w", err))
	}
	reportJSON = append(reportJSON, '\n')

	if err := writeBytes("report.json", reportJSON); err != nil {
		return cleanupOnErr(fmt.Errorf("write report.json to archive: %w", err))
	}
	if err := writeBytes("session.log", logBytes); err != nil {
		return cleanupOnErr(fmt.Errorf("write session.log to archive: %w", err))
	}
	files += 2
	total += int64(len(reportJSON) + len(logBytes))

	if err := tw.Close(); err != nil {
		return cleanupOnErr(err)
	}
	if err := gw.Close(); err != nil {
		return cleanupOnErr(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(outFile)
		return 0, 0, nil, err
	}
	return files, total, report, nil
}

func (m *Manager) evidenceDir(id string) string {
	return filepath.Join(m.StateDir, "evidence", id)
}

func (m *Manager) artifactsPath(id string) string {
	return filepath.Join(m.evidenceDir(id), "artifacts")
}

// evidenceProfilePath is the copy of an image's profile. Evidence can outlive the
// image, and redaction needs the profile.
func (m *Manager) evidenceProfilePath(id string) string {
	return filepath.Join(m.evidenceDir(id), "profile.json")
}

func (m *Manager) removeEvidence(id string) error {
	return RemoveDirForce(m.evidenceDir(id))
}

func removeFileIfExists(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// RemoveDirForce removes a directory even when parts of it are read-only.
func RemoveDirForce(dir string) error {
	err := os.RemoveAll(dir)
	if err == nil {
		return nil
	}
	_ = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr == nil && entry.IsDir() {
			_ = os.Chmod(path, 0o700)
		}
		return nil
	})
	return os.RemoveAll(dir)
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// hashPathSHA256 computes a deterministic SHA-256 digest of a regular file or
// directory tree (skipping .git, symlinks, and special files), bounded so huge
// overlays do not stall open.
func hashPathSHA256(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return ""
		}
		sum, err := hashFileSHA256(path)
		if err != nil {
			return ""
		}
		return sum
	}

	const maxFiles = 2000
	const maxBytes = 64 * 1024 * 1024

	type entry struct {
		rel  string
		full string
	}
	var entries []entry
	var totalBytes int64
	limitExceeded := false

	_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if len(entries) >= maxFiles {
			limitExceeded = true
			return fs.SkipAll
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		totalBytes += fi.Size()
		if totalBytes > maxBytes {
			limitExceeded = true
			return fs.SkipAll
		}
		rel, err := filepath.Rel(path, p)
		if err != nil {
			return nil
		}
		entries = append(entries, entry{rel: filepath.ToSlash(rel), full: p})
		return nil
	})
	if limitExceeded {
		return ""
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].rel < entries[j].rel })
	h := sha256.New()
	for _, e := range entries {
		fsum, err := hashFileSHA256(e.full)
		if err != nil {
			return ""
		}
		_, _ = io.WriteString(h, e.rel+"\x00"+fsum+"\n")
	}
	return hex.EncodeToString(h.Sum(nil))
}
