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
	return m.buildEvidenceReport(*sess)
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
	return m.readRedactedLog(*sess)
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
				return nil, fmt.Errorf("%w: cannot attach text log %s", ErrRedactionUnavailable, p)
			}
		}
	}
	return m.attachFiles(sess.ID, paths, normKind, redactor)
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

	redactor, _ := m.sessionRedactor(*sess)
	report, err := m.buildEvidenceReport(*sess)
	if err != nil {
		return nil, err
	}
	logText, err := m.readRedactedLog(*sess)
	if err != nil {
		return nil, err
	}
	reportJSON, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode evidence report: %w", err)
	}
	reportJSON = append(reportJSON, '\n')

	lower := strings.ToLower(absOut)
	if strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") {
		files, totalBytes, err := m.exportTarGz(sess.ID, absOut, reportJSON, []byte(logText), report.Artifacts, redactor)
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

	files, totalBytes, err := m.exportDir(sess.ID, absOut, reportJSON, []byte(logText), report.Artifacts, redactor)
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

// sessionRedactor returns a Redactor seeded with the sensitive env values from
// the session's profile file (without storing plaintext secrets in SQLite).
// The second return value is true only when the profile file still exists and
// matches sess.ProfileSHA256.
func (m *Manager) sessionRedactor(sess Session) (*redact.Redactor, bool) {
	if strings.TrimSpace(sess.ProfilePath) == "" || strings.TrimSpace(sess.ProfileSHA256) == "" {
		return redact.New(), false
	}
	sum, err := hashFileSHA256(sess.ProfilePath)
	if err != nil || sum != sess.ProfileSHA256 {
		return redact.New(), false
	}
	p, err := profile.LoadFile(sess.ProfilePath)
	if err != nil {
		return redact.New(), false
	}
	return redact.New(redact.ExtractSensitiveEnv(p.Env)...), true
}

func (m *Manager) buildEvidenceReport(sess Session) (*EvidenceReport, error) {
	redactor, redactorOK := m.sessionRedactor(sess)
	logText, err := m.readRedactedLog(sess)
	if err != nil {
		return nil, err
	}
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

	artifacts, err := m.scanArtifacts(sess.ID, redactor, redactorOK)
	if err != nil {
		return nil, err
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

	report := &EvidenceReport{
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
	return report, nil
}

func (m *Manager) readRedactedLog(sess Session) (string, error) {
	data, err := os.ReadFile(m.logPath(sess.ID))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("read session log: %w", err)
	}
	redactor, _ := m.sessionRedactor(sess)
	return redactor.Text(string(data)), nil
}

func withinDir(path, root string) bool {
	return path == root || strings.HasPrefix(path, root+string(filepath.Separator))
}

// resolveParentPath resolves symlinks in the parent directory of abs while
// keeping the final path element intact so sandboxed symlink leaves are detected.
func resolveParentPath(abs string) string {
	parentReal, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return abs
	}
	return filepath.Join(parentReal, filepath.Base(abs))
}

// openSourceFile opens a file to attach as an artifact. If the path lies inside
// the session's writable volume or evidence directory (even via a symlinked
// StateDir), it opens the file through os.Root with O_NONBLOCK and verifies
// on the open descriptor that it is a regular file, eliminating TOCTOU races.
func (m *Manager) openSourceFile(id, path string) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalidArtifact, path, err)
	}
	resolved := resolveParentPath(abs)
	volDir := m.volumePath(id)
	evDir := m.evidenceDir(id)

	var (
		f *os.File
	)
	for _, sandboxRoot := range []string{volDir, evDir} {
		candidate := ""
		if withinDir(resolved, sandboxRoot) {
			candidate = resolved
		} else if withinDir(abs, sandboxRoot) {
			candidate = abs
		}
		if candidate == "" {
			continue
		}
		rel, err := filepath.Rel(sandboxRoot, candidate)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			return nil, fmt.Errorf("%w: %s resolves outside session directory", ErrInvalidArtifact, path)
		}
		srcRoot, err := os.OpenRoot(sandboxRoot)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrInvalidArtifact, path, err)
		}
		f, err = srcRoot.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		_ = srcRoot.Close()
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrInvalidArtifact, path, err)
		}
		info, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("%w: %s: %v", ErrInvalidArtifact, path, err)
		}
		if !info.Mode().IsRegular() {
			_ = f.Close()
			return nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalidArtifact, path)
		}
		return f, nil
	}

	f, err = os.OpenFile(abs, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalidArtifact, path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalidArtifact, path, err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalidArtifact, path)
	}
	return f, nil
}

func (m *Manager) validateAttachSources(id string, paths []string) error {
	for _, p := range paths {
		f, err := m.openSourceFile(id, p)
		if err != nil {
			return err
		}
		_ = f.Close()
	}
	return nil
}

func (m *Manager) attachFiles(id string, paths []string, kind string, redactor *redact.Redactor) ([]ArtifactInfo, error) {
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
		f, err := m.openSourceFile(id, p)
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
			return nil, fmt.Errorf("%w: invalid filename %q", ErrInvalidArtifact, src)
		}
		rel, outFile, err := createUniqueInRoot(root, subDir, name)
		if err != nil {
			return nil, fmt.Errorf("create artifact %s: %w", src, err)
		}
		if err := copyReaderToWriter(sources[i], src, outFile, redactor); err != nil {
			_ = outFile.Close()
			_ = root.Remove(rel)
			return nil, fmt.Errorf("copy artifact %s: %w", src, err)
		}
		if err := outFile.Close(); err != nil {
			_ = root.Remove(rel)
			return nil, fmt.Errorf("close artifact %s: %w", src, err)
		}
		art, ok, err := statArtifactInRoot(root, rel, redactor)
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

func (m *Manager) scanArtifacts(id string, redactor *redact.Redactor, redactorOK bool) ([]ArtifactInfo, error) {
	baseDir := m.artifactsPath(id)
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []ArtifactInfo{}, nil
		}
		return nil, fmt.Errorf("open artifacts root: %w", err)
	}
	defer root.Close()

	artifacts := []ArtifactInfo{}
	err = filepath.WalkDir(baseDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		// Only regular files are collected; skip symlinks, FIFOs, sockets, and devices.
		if !d.Type().IsRegular() {
			return nil
		}
		// Omit text log artifacts when profile integrity cannot be verified for redaction.
		if !redactorOK && isTextArtifact(path) {
			return nil
		}
		rel, err := filepath.Rel(baseDir, path)
		if err != nil {
			return err
		}
		art, ok, err := statArtifactInRoot(root, filepath.ToSlash(rel), redactor)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		artifacts = append(artifacts, art)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan artifacts: %w", err)
	}
	sort.Slice(artifacts, func(i, j int) bool {
		return artifacts[i].Path < artifacts[j].Path
	})
	return artifacts, nil
}

// openArtifactInRoot safely opens rel inside root with O_NONBLOCK and verifies
// on the open descriptor that it is a regular file. Returns (nil, nil, nil) if
// the entry was removed, swapped to a non-regular file, or escaped root.
func openArtifactInRoot(root *os.Root, rel string) (*os.File, fs.FileInfo, error) {
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, nil
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, nil
	}
	return f, info, nil
}

func statArtifactInRoot(root *os.Root, relPath string, redactor *redact.Redactor) (ArtifactInfo, bool, error) {
	f, info, err := openArtifactInRoot(root, relPath)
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
	if isTextArtifact(relPath) {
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
	ext := strings.ToLower(filepath.Ext(relPath))
	ct := mime.TypeByExtension(ext)
	if ct == "" {
		ct = "application/octet-stream"
	}
	kind := classifyArtifact(relPath, ext)
	return ArtifactInfo{
		Name:        filepath.Base(relPath),
		Kind:        kind,
		Path:        relPath,
		SizeBytes:   size,
		SHA256:      sum,
		ContentType: ct,
		ModifiedAt:  info.ModTime().UTC(),
	}, true, nil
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
	if isTextArtifact(name) {
		data, err := io.ReadAll(src)
		if err != nil {
			return err
		}
		if redactor == nil {
			redactor = redact.New()
		}
		_, err = io.WriteString(dst, redactor.Text(string(data)))
		return err
	}
	_, err := io.Copy(dst, src)
	return err
}

func (m *Manager) exportDir(id, outDir string, reportJSON, logBytes []byte, artifacts []ArtifactInfo, redactor *redact.Redactor) (int, int64, error) {
	if info, err := os.Stat(outDir); err == nil {
		if !info.IsDir() {
			return 0, 0, fmt.Errorf("%w: export path %s already exists and is not a directory", ErrInvalidOption, outDir)
		}
		entries, err := os.ReadDir(outDir)
		if err != nil {
			return 0, 0, fmt.Errorf("read export directory: %w", err)
		}
		if len(entries) > 0 {
			return 0, 0, fmt.Errorf("%w: export directory %s is not empty", ErrInvalidOption, outDir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, 0, fmt.Errorf("stat export directory: %w", err)
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return 0, 0, fmt.Errorf("create export directory: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "report.json"), reportJSON, 0o644); err != nil {
		return 0, 0, fmt.Errorf("write report.json: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "session.log"), logBytes, 0o644); err != nil {
		return 0, 0, fmt.Errorf("write session.log: %w", err)
	}
	files := 2
	total := int64(len(reportJSON) + len(logBytes))

	if len(artifacts) == 0 {
		return files, total, nil
	}
	root, err := os.OpenRoot(m.artifactsPath(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return files, total, nil
		}
		return 0, 0, fmt.Errorf("open artifacts root: %w", err)
	}
	defer root.Close()

	for _, a := range artifacts {
		srcFile, _, err := openArtifactInRoot(root, a.Path)
		if err != nil {
			return 0, 0, fmt.Errorf("open artifact %s: %w", a.Path, err)
		}
		if srcFile == nil {
			continue
		}
		dst := filepath.Join(outDir, "artifacts", filepath.FromSlash(a.Path))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			_ = srcFile.Close()
			return 0, 0, fmt.Errorf("create artifact export directory: %w", err)
		}
		outFile, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			_ = srcFile.Close()
			return 0, 0, fmt.Errorf("create exported artifact %s: %w", a.Path, err)
		}
		copyErr := copyReaderToWriter(srcFile, a.Path, outFile, redactor)
		closeErr := outFile.Close()
		_ = srcFile.Close()
		if copyErr != nil {
			return 0, 0, fmt.Errorf("export artifact %s: %w", a.Path, copyErr)
		}
		if closeErr != nil {
			return 0, 0, fmt.Errorf("close exported artifact %s: %w", a.Path, closeErr)
		}
		if info, err := os.Stat(dst); err == nil {
			total += info.Size()
		}
		files++
	}
	return files, total, nil
}

func (m *Manager) exportTarGz(id, outFile string, reportJSON, logBytes []byte, artifacts []ArtifactInfo, redactor *redact.Redactor) (int, int64, error) {
	if err := os.MkdirAll(filepath.Dir(outFile), 0o755); err != nil {
		return 0, 0, fmt.Errorf("create archive parent directory: %w", err)
	}
	f, err := os.OpenFile(outFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, 0, fmt.Errorf("create archive: %w", err)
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

	cleanupOnErr := func(err error) (int, int64, error) {
		_ = tw.Close()
		_ = gw.Close()
		_ = f.Close()
		_ = os.Remove(outFile)
		return 0, 0, err
	}

	if err := writeBytes("report.json", reportJSON); err != nil {
		return cleanupOnErr(fmt.Errorf("write report.json to archive: %w", err))
	}
	if err := writeBytes("session.log", logBytes); err != nil {
		return cleanupOnErr(fmt.Errorf("write session.log to archive: %w", err))
	}
	files := 2
	total := int64(len(reportJSON) + len(logBytes))

	if redactor == nil {
		redactor = redact.New()
	}
	if len(artifacts) > 0 {
		root, err := os.OpenRoot(m.artifactsPath(id))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return cleanupOnErr(fmt.Errorf("open artifacts root: %w", err))
		}
		if root != nil {
			defer root.Close()
			for _, a := range artifacts {
				srcFile, _, err := openArtifactInRoot(root, a.Path)
				if err != nil {
					return cleanupOnErr(fmt.Errorf("open artifact %s: %w", a.Path, err))
				}
				if srcFile == nil {
					continue
				}
				data, err := io.ReadAll(srcFile)
				_ = srcFile.Close()
				if err != nil {
					return cleanupOnErr(fmt.Errorf("read artifact %s: %w", a.Path, err))
				}
				if isTextArtifact(a.Path) {
					data = []byte(redactor.Text(string(data)))
				}
				if err := writeBytes("artifacts/"+a.Path, data); err != nil {
					return cleanupOnErr(fmt.Errorf("write artifact %s to archive: %w", a.Path, err))
				}
				files++
				total += int64(len(data))
			}
		}
	}

	if err := tw.Close(); err != nil {
		return cleanupOnErr(err)
	}
	if err := gw.Close(); err != nil {
		return cleanupOnErr(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(outFile)
		return 0, 0, err
	}
	return files, total, nil
}

func (m *Manager) evidenceDir(id string) string {
	return filepath.Join(m.StateDir, "evidence", id)
}

func (m *Manager) artifactsPath(id string) string {
	return filepath.Join(m.evidenceDir(id), "artifacts")
}

func (m *Manager) removeEvidence(id string) error {
	return removeDirForce(m.evidenceDir(id))
}

func removeFileIfExists(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func removeDirForce(dir string) error {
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
