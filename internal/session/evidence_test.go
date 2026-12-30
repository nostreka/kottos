package session

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nostreka/kottos/internal/profile"
	"github.com/nostreka/kottos/internal/redact"
	"github.com/nostreka/kottos/internal/sandbox"
)

func TestEvidencePassingFailingRedactionAndExport(t *testing.T) {
	stateDir := t.TempDir()
	projectDir := t.TempDir()
	overlayDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(overlayDir, "bundle.js"), []byte("console.log('v1');\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// App emits fake secrets on stdout/stderr, writes artifacts to $KOTTOS_ARTIFACTS, and sleeps.
	script := `
echo "booting with raw env secret: $DEMO_API_TOKEN"
echo "raw signing value: $SIGNING_KEY"
echo "API_KEY=fake-secret-key-002"
echo "Authorization: Bearer fake-bearer-token-003" >&2
echo "db=postgres://tester:fake-db-pass-004@localhost:5432/app"
printf "in-sandbox-result\n" > "$KOTTOS_ARTIFACTS/env-report.json"
printf "sandbox log line with %s\n" "$SIGNING_KEY" > "$KOTTOS_ARTIFACTS/app.log"
sleep 30
`
	profPath := filepath.Join(projectDir, "kottos.profile.json")
	profJSON := `{
  "version": 1,
  "name": "evidence-demo",
  "command": ["sh", "-c", ` + mustJSONString(t, script) + `],
  "env": {
    "DEMO_API_TOKEN": "fake-env-literal-secret-001",
    "SIGNING_KEY": "raw-signing-key-literal-007"
  },
  "permissions": {
    "tools": ["sleep"]
  }
}`
	if err := os.WriteFile(profPath, []byte(profJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := profile.LoadFile(profPath)
	if err != nil {
		t.Fatalf("load profile: %v", err)
	}

	mgr, err := NewManager(stateDir)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	defer mgr.CloseStore()

	openRes, err := mgr.Open(context.Background(), OpenOptions{
		Profile:       p,
		Overlay:       overlayDir,
		RequestID:     "req-ev-pass",
		Owner:         "agent-1",
		KottosVersion: "0.4.0-test",
		EvidenceTTL:   5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	sessID := openRes.Session.ID

	// Wait briefly for the shell script to flush its log and write $KOTTOS_ARTIFACTS/app.log.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(openRes.Session.ArtifactsDir, "app.log")); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Prepare a PNG screenshot and a text log artifact containing a fake secret marker and raw profile token.
	tmpArtifacts := t.TempDir()
	pngBytes := []byte("\x89PNG\r\n\x1a\nfake-png-payload")
	shotPath := filepath.Join(tmpArtifacts, "page.png")
	if err := os.WriteFile(shotPath, pngBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	extraLogPath := filepath.Join(tmpArtifacts, "runner.log")
	if err := os.WriteFile(extraLogPath, []byte("step 1 ok\nSECRET_TOKEN=fake-artifact-secret-006\nraw=fake-env-literal-secret-001\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	closeRes, err := mgr.CloseWithOptions(sessID, CloseOptions{
		RequestID:   "req-ev-close-pass",
		Outcome:     "pass",
		Summary:     "verified login with password=fake-summary-secret-005 and bare fake-env-literal-secret-001",
		Screenshots: []string{shotPath},
		Artifacts:   []string{extraLogPath},
	})
	if err != nil {
		t.Fatalf("close: %v", err)
	}
	if closeRes.Session.Outcome != OutcomePassed {
		t.Fatalf("expected outcome passed, got %q", closeRes.Session.Outcome)
	}
	if closeRes.Session.EvidenceExpiresAt == nil {
		t.Fatalf("expected evidence_expires_at to be set on close")
	}

	// Retrieve evidence after close.
	report, err := mgr.Evidence(sessID)
	if err != nil {
		t.Fatalf("evidence: %v", err)
	}
	if report.KottosVersion != "0.4.0-test" || report.Outcome != OutcomePassed || report.State != StateClosed {
		t.Fatalf("unexpected report header: %+v", report)
	}
	if report.Profile.SHA256 == "" || report.Overlay == nil || report.Overlay.SHA256 == "" {
		t.Fatalf("expected profile and overlay sha256 digests: profile=%+v overlay=%+v", report.Profile, report.Overlay)
	}
	if report.RequestID != "req-ev-pass" || report.CloseRequestID != "req-ev-close-pass" {
		t.Fatalf("unexpected request ids: %s / %s", report.RequestID, report.CloseRequestID)
	}
	if report.Timings.ReadyAt == nil || report.Timings.ClosedAt == nil || report.Timings.EvidenceExpiresAt == nil {
		t.Fatalf("missing timings: %+v", report.Timings)
	}
	if report.ScreenshotsCount != 1 || report.ArtifactsCount != 4 {
		t.Fatalf("expected 1 screenshot and 4 total artifacts, got screenshots=%d total=%d (%+v)", report.ScreenshotsCount, report.ArtifactsCount, report.Artifacts)
	}

	// Check raw log file on disk, EvidenceLogs, and report JSON for secret leaks.
	rawLog, err := os.ReadFile(mgr.logPath(sessID))
	if err != nil {
		t.Fatalf("read raw log: %v", err)
	}
	evLogs, err := mgr.EvidenceLogs(sessID)
	if err != nil {
		t.Fatalf("evidence logs: %v", err)
	}
	reportJSON, _ := json.Marshal(report)

	forbidden := []string{
		"fake-env-literal-secret-001",
		"fake-secret-key-002",
		"fake-bearer-token-003",
		"fake-db-pass-004",
		"fake-summary-secret-005",
		"fake-artifact-secret-006",
		"raw-signing-key-literal-007",
	}
	for _, secret := range forbidden {
		if strings.Contains(string(rawLog), secret) {
			t.Fatalf("raw log on disk leaked %q:\n%s", secret, string(rawLog))
		}
		if strings.Contains(evLogs, secret) {
			t.Fatalf("EvidenceLogs leaked %q:\n%s", secret, evLogs)
		}
		if strings.Contains(string(reportJSON), secret) {
			t.Fatalf("EvidenceReport JSON leaked %q:\n%s", secret, string(reportJSON))
		}
	}
	if !strings.Contains(evLogs, redact.Placeholder) {
		t.Fatalf("expected redaction placeholder in logs:\n%s", evLogs)
	}

	// Export to directory.
	exportDir := filepath.Join(t.TempDir(), "bundle")
	dirRes, err := mgr.ExportEvidence(sessID, exportDir)
	if err != nil {
		t.Fatalf("export dir: %v", err)
	}
	if dirRes.Format != "dir" || dirRes.FilesCount != 6 {
		t.Fatalf("unexpected dir export result: %+v", dirRes)
	}
	// Exporting again into the same non-empty directory must be refused.
	if _, err := mgr.ExportEvidence(sessID, exportDir); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("expected ErrInvalidOption exporting into non-empty dir, got %v", err)
	}
	gotPNG, err := os.ReadFile(filepath.Join(exportDir, "artifacts", "screenshots", "page.png"))
	if err != nil || !bytes.Equal(gotPNG, pngBytes) {
		t.Fatalf("exported PNG mismatch: err=%v len=%d", err, len(gotPNG))
	}
	exportedAppLog, err := os.ReadFile(filepath.Join(exportDir, "artifacts", "app.log"))
	if err != nil {
		t.Fatalf("read exported app.log: %v", err)
	}
	if strings.Contains(string(exportedAppLog), "raw-signing-key-literal-007") {
		t.Fatalf("exported app.log leaked SIGNING_KEY:\n%s", string(exportedAppLog))
	}
	// Verify report SHA256 and SizeBytes for app.log match the exported redacted bytes.
	appLogDigest := sha256.Sum256(exportedAppLog)
	appLogSHA := hex.EncodeToString(appLogDigest[:])
	foundAppLog := false
	for _, a := range report.Artifacts {
		if a.Path == "app.log" {
			foundAppLog = true
			if a.SizeBytes != int64(len(exportedAppLog)) || a.SHA256 != appLogSHA {
				t.Fatalf("app.log metadata mismatch: report=(%d, %s) exported=(%d, %s)", a.SizeBytes, a.SHA256, len(exportedAppLog), appLogSHA)
			}
		}
	}
	if !foundAppLog {
		t.Fatalf("app.log missing from report artifacts")
	}
	exportedRunnerLog, err := os.ReadFile(filepath.Join(exportDir, "artifacts", "runner.log"))
	if err != nil {
		t.Fatalf("read exported runner.log: %v", err)
	}
	if strings.Contains(string(exportedRunnerLog), "fake-artifact-secret-006") || strings.Contains(string(exportedRunnerLog), "fake-env-literal-secret-001") {
		t.Fatalf("exported runner.log leaked secret:\n%s", string(exportedRunnerLog))
	}

	// Export to tar.gz archive.
	archivePath := filepath.Join(t.TempDir(), "bundle.tar.gz")
	tarRes, err := mgr.ExportEvidence(sessID, archivePath)
	if err != nil {
		t.Fatalf("export tar.gz: %v", err)
	}
	if tarRes.Format != "tar.gz" || tarRes.FilesCount != 6 {
		t.Fatalf("unexpected tar.gz export result: %+v", tarRes)
	}
	names := listTarGzEntries(t, archivePath)
	for _, want := range []string{"report.json", "session.log", "artifacts/app.log", "artifacts/env-report.json", "artifacts/runner.log", "artifacts/screenshots/page.png"} {
		if !names[want] {
			t.Fatalf("archive missing %q; entries=%v", want, names)
		}
	}
}

func TestEvidenceRetentionAndExpiry(t *testing.T) {
	stateDir := t.TempDir()
	projectDir := t.TempDir()
	profPath := filepath.Join(projectDir, "kottos.profile.json")
	if err := os.WriteFile(profPath, []byte(`{"version": 1, "name": "expiry-demo", "command": ["sh", "-c", "echo alive; sleep 30"], "permissions": {"tools": ["sleep"]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := profile.LoadFile(profPath)
	if err != nil {
		t.Fatal(err)
	}

	mgr, err := NewManager(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.CloseStore()

	// Policy max_evidence_ttl_seconds enforcement.
	policy := &sandbox.Policy{Version: sandbox.PolicyVersion, MaxEvidenceTTLSeconds: 60}
	if _, err := mgr.Open(context.Background(), OpenOptions{
		Profile:     p,
		Policy:      policy,
		RequestID:   "req-too-long-ev",
		EvidenceTTL: 5 * time.Minute,
	}); !errors.Is(err, sandbox.ErrDenied) {
		t.Fatalf("expected ErrDenied for evidence TTL above policy limit, got %v", err)
	}

	openRes, err := mgr.Open(context.Background(), OpenOptions{
		Profile:   p,
		RequestID: "req-ev-expire",
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	sessID := openRes.Session.ID

	// Close with a short evidence retention window.
	if _, err := mgr.CloseWithOptions(sessID, CloseOptions{
		RequestID:   "req-ev-expire-close",
		Outcome:     "fail",
		EvidenceTTL: 200 * time.Millisecond,
	}); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Immediately retrievable before expiry.
	rep, err := mgr.Evidence(sessID)
	if err != nil {
		t.Fatalf("expected evidence to be available before expiry: %v", err)
	}
	if rep.Outcome != OutcomeFailed {
		t.Fatalf("expected outcome failed, got %q", rep.Outcome)
	}

	// Wait for retention window to elapse.
	time.Sleep(300 * time.Millisecond)

	if _, err := mgr.Evidence(sessID); !errors.Is(err, ErrEvidenceExpired) {
		t.Fatalf("expected ErrEvidenceExpired after retention window, got %v", err)
	}
	if _, err := mgr.EvidenceLogs(sessID); !errors.Is(err, ErrEvidenceExpired) {
		t.Fatalf("expected ErrEvidenceExpired for logs, got %v", err)
	}
	if _, err := mgr.ExportEvidence(sessID, filepath.Join(t.TempDir(), "out")); !errors.Is(err, ErrEvidenceExpired) {
		t.Fatalf("expected ErrEvidenceExpired for export, got %v", err)
	}

	// Verify files were physically purged from disk.
	if _, err := os.Stat(mgr.evidenceDir(sessID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected evidence dir to be removed, stat err=%v", err)
	}
	if _, err := os.Stat(mgr.logPath(sessID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected log file to be removed, stat err=%v", err)
	}

	// Request ID conflict protection still works after evidence expiry.
	if _, err := mgr.Open(context.Background(), OpenOptions{
		Profile:   p,
		RequestID: "req-ev-expire",
	}); !errors.Is(err, ErrRequestIDConflict) {
		t.Fatalf("expected ErrRequestIDConflict for reused request_id of closed session, got %v", err)
	}
}

func TestEvidenceCleanedUpOnFailedStartAndRedactsErrorTail(t *testing.T) {
	stateDir := t.TempDir()
	projectDir := t.TempDir()
	profPath := filepath.Join(projectDir, "kottos.profile.json")
	if err := os.WriteFile(profPath, []byte(`{"version": 1, "name": "fail-start", "command": ["sh", "-c", "echo API_KEY=fake-startup-secret-999; exit 1"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := profile.LoadFile(profPath)
	if err != nil {
		t.Fatal(err)
	}

	mgr, err := NewManager(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.CloseStore()

	_, err = mgr.Open(context.Background(), OpenOptions{
		Profile:   p,
		RequestID: "req-fail-start",
	})
	if err == nil {
		t.Fatalf("expected start failure")
	}
	if strings.Contains(err.Error(), "fake-startup-secret-999") {
		t.Fatalf("startup error leaked secret: %v", err)
	}

	entries, err := os.ReadDir(filepath.Join(stateDir, "evidence"))
	if err != nil {
		t.Fatalf("read evidence dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no leftover evidence directories after failed start, found %d", len(entries))
	}
}

func TestStoreMigratesPreEvidenceSchema(t *testing.T) {
	stateDir := t.TempDir()
	dbPath := filepath.Join(stateDir, "kottos.db")
	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	// Pre-T04 schema without evidence columns.
	_, err = db.Exec(`
CREATE TABLE sessions (
	id TEXT PRIMARY KEY,
	slot INTEGER,
	state TEXT NOT NULL,
	owner TEXT NOT NULL,
	profile_name TEXT NOT NULL,
	profile_version INTEGER NOT NULL,
	profile_channel TEXT NOT NULL DEFAULT '',
	profile_path TEXT NOT NULL,
	work_dir TEXT NOT NULL DEFAULT '',
	volume_dir TEXT NOT NULL DEFAULT '',
	network TEXT NOT NULL DEFAULT 'loopback',
	overlay TEXT NOT NULL DEFAULT '',
	request_id TEXT NOT NULL UNIQUE,
	close_request_id TEXT NOT NULL DEFAULT '',
	pid INTEGER NOT NULL DEFAULT 0,
	pgid INTEGER NOT NULL DEFAULT 0,
	boot_id TEXT NOT NULL DEFAULT '',
	process_start_ticks INTEGER NOT NULL DEFAULT 0,
	port INTEGER NOT NULL DEFAULT 0,
	endpoint TEXT NOT NULL DEFAULT '',
	log_path TEXT NOT NULL DEFAULT '',
	ttl_seconds INTEGER NOT NULL DEFAULT 0,
	expires_at TEXT NOT NULL DEFAULT '',
	memory_mb INTEGER NOT NULL DEFAULT 0,
	cpus REAL NOT NULL DEFAULT 0,
	processes INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	closed_at TEXT NOT NULL DEFAULT ''
);
INSERT INTO sessions (id, state, owner, profile_name, profile_version, profile_path, request_id, created_at, updated_at)
VALUES ('ses_legacy1', 'closed', 'alice', 'demo', 1, '/tmp/p.json', 'req_legacy1', '2026-01-01T00:00:00Z', '2026-01-01T00:01:00Z');
`)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	mgr, err := NewManager(stateDir)
	if err != nil {
		t.Fatalf("NewManager on pre-T04 database failed: %v", err)
	}
	defer mgr.CloseStore()

	sess, err := mgr.Get("ses_legacy1")
	if err != nil {
		t.Fatalf("get migrated session: %v", err)
	}
	if sess.ID != "ses_legacy1" || sess.State != StateClosed {
		t.Fatalf("unexpected migrated session: %+v", sess)
	}
	// Migrated old closed record must expire based on closed_at/updated_at instead of staying open forever.
	if !sess.EvidenceExpired {
		t.Fatalf("expected migrated old closed session to have expired evidence, got %+v", sess)
	}
	if _, err := mgr.Evidence("ses_legacy1"); !errors.Is(err, ErrEvidenceExpired) {
		t.Fatalf("expected ErrEvidenceExpired on migrated old session, got %v", err)
	}
}

func TestEvidenceReviewRegressions(t *testing.T) {
	t.Run("exact sub-second evidence TTL from open and policy limit persisted on close", func(t *testing.T) {
		stateDir := t.TempDir()
		projectDir := t.TempDir()
		profPath := filepath.Join(projectDir, "kottos.profile.json")
		if err := os.WriteFile(profPath, []byte(`{"version": 1, "name": "ttl-exact", "command": ["sh", "-c", "sleep 30"], "permissions": {"tools": ["sleep"]}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := profile.LoadFile(profPath)
		if err != nil {
			t.Fatal(err)
		}
		mgr, err := NewManager(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.CloseStore()

		policy := &sandbox.Policy{Version: sandbox.PolicyVersion, MaxEvidenceTTLSeconds: 5}
		openRes, err := mgr.Open(context.Background(), OpenOptions{
			Profile:     p,
			Policy:      policy,
			RequestID:   "req-exact-ttl",
			EvidenceTTL: 200 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		sessID := openRes.Session.ID

		// Close WITHOUT repeating policy must still reject --evidence-ttl exceeding open's policy limit.
		if _, err := mgr.CloseWithOptions(sessID, CloseOptions{
			RequestID:   "req-close-denied",
			EvidenceTTL: 10 * time.Second,
		}); !errors.Is(err, sandbox.ErrDenied) {
			t.Fatalf("expected ErrDenied enforcing persisted max_evidence_ttl_seconds, got %v", err)
		}

		// Close without overriding TTL uses the exact 200ms from open (not rounded to 1s).
		if _, err := mgr.CloseWithOptions(sessID, CloseOptions{RequestID: "req-close-ok"}); err != nil {
			t.Fatalf("close: %v", err)
		}
		time.Sleep(300 * time.Millisecond)
		if _, err := mgr.Evidence(sessID); !errors.Is(err, ErrEvidenceExpired) {
			t.Fatalf("expected exact 200ms open evidence TTL to expire within 300ms, got %v", err)
		}
	})

	t.Run("auto-expired session counts evidence TTL from expires_at", func(t *testing.T) {
		stateDir := t.TempDir()
		projectDir := t.TempDir()
		profPath := filepath.Join(projectDir, "kottos.profile.json")
		if err := os.WriteFile(profPath, []byte(`{"version": 1, "name": "auto-exp", "command": ["sh", "-c", "sleep 30"], "permissions": {"tools": ["sleep"]}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := profile.LoadFile(profPath)
		if err != nil {
			t.Fatal(err)
		}
		mgr, err := NewManager(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.CloseStore()

		openRes, err := mgr.Open(context.Background(), OpenOptions{
			Profile:     p,
			RequestID:   "req-auto-exp",
			TTL:         shortTTL,
			EvidenceTTL: 150 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		// Wait past both TTL and evidence TTL before the first read.
		time.Sleep(time.Until(*openRes.Session.ExpiresAt) + 450*time.Millisecond)
		if _, err := mgr.Evidence(openRes.Session.ID); !errors.Is(err, ErrEvidenceExpired) {
			t.Fatalf("expected evidence to already be expired from expires_at, got %v", err)
		}
	})

	t.Run("attach artifact from KOTTOS_VOLUME on close and idempotent repeat close", func(t *testing.T) {
		stateDir := t.TempDir()
		projectDir := t.TempDir()
		profPath := filepath.Join(projectDir, "kottos.profile.json")
		if err := os.WriteFile(profPath, []byte(`{"version": 1, "name": "vol-attach", "command": ["sh", "-c", "echo vol-data > \"$KOTTOS_VOLUME/from-vol.txt\"; sleep 30"], "permissions": {"tools": ["sleep"]}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := profile.LoadFile(profPath)
		if err != nil {
			t.Fatal(err)
		}
		mgr, err := NewManager(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.CloseStore()

		openRes, err := mgr.Open(context.Background(), OpenOptions{Profile: p, RequestID: "req-vol-attach"})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		volFile := filepath.Join(openRes.Session.VolumeDir, "from-vol.txt")
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(volFile); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}

		// Close attaches file from KOTTOS_VOLUME before removing volume.
		if _, err := mgr.CloseWithOptions(openRes.Session.ID, CloseOptions{
			RequestID: "req-vol-close-1",
			Outcome:   "pass",
			Artifacts: []string{volFile},
		}); err != nil {
			t.Fatalf("close attaching volume file failed: %v", err)
		}
		rep, err := mgr.Evidence(openRes.Session.ID)
		if err != nil || rep.ArtifactsCount != 1 {
			t.Fatalf("expected 1 preserved artifact from volume, err=%v rep=%+v", err, rep)
		}
		// Repeat close with the now-deleted volume file must succeed with AlreadyClosed.
		again, err := mgr.CloseWithOptions(openRes.Session.ID, CloseOptions{
			RequestID: "req-vol-close-2",
			Artifacts: []string{volFile},
		})
		if err != nil || !again.AlreadyClosed {
			t.Fatalf("expected repeat close to return AlreadyClosed without error, err=%v res=%+v", err, again)
		}
	})

	t.Run("FIFOs in overlay or artifacts do not block and are rejected by AddArtifacts", func(t *testing.T) {
		stateDir := t.TempDir()
		projectDir := t.TempDir()
		overlayDir := t.TempDir()
		fifoInOverlay := filepath.Join(overlayDir, "pipe.fifo")
		if err := syscall.Mkfifo(fifoInOverlay, 0o600); err != nil {
			t.Skipf("mkfifo unsupported: %v", err)
		}

		profPath := filepath.Join(projectDir, "kottos.profile.json")
		if err := os.WriteFile(profPath, []byte(`{"version": 1, "name": "fifo-test", "command": ["sh", "-c", "sleep 30"], "permissions": {"tools": ["sleep"]}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := profile.LoadFile(profPath)
		if err != nil {
			t.Fatal(err)
		}
		mgr, err := NewManager(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.CloseStore()

		openRes, err := mgr.Open(context.Background(), OpenOptions{
			Profile:   p,
			Overlay:   overlayDir,
			RequestID: "req-fifo",
		})
		if err != nil {
			t.Fatalf("open with FIFO in overlay failed: %v", err)
		}
		defer func() { _, _ = mgr.Close(openRes.Session.ID, "cleanup") }()

		// Put a FIFO inside the session's artifacts dir; Evidence must skip it without blocking.
		fifoInArt := filepath.Join(openRes.Session.ArtifactsDir, "art.fifo")
		if err := syscall.Mkfifo(fifoInArt, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.Evidence(openRes.Session.ID); err != nil {
			t.Fatalf("Evidence with FIFO in artifacts failed: %v", err)
		}
		// Explicitly attaching a FIFO must be rejected.
		if _, err := mgr.AddArtifacts(openRes.Session.ID, []string{fifoInOverlay}, ArtifactKindArtifact); !errors.Is(err, ErrInvalidArtifact) {
			t.Fatalf("expected ErrInvalidArtifact for FIFO attachment, got %v", err)
		}
	})

	t.Run("background child holding stdout does not hide immediate start failure", func(t *testing.T) {
		stateDir := t.TempDir()
		projectDir := t.TempDir()
		profPath := filepath.Join(projectDir, "kottos.profile.json")
		if err := os.WriteFile(profPath, []byte(`{"version": 1, "name": "bg-fail", "command": ["sh", "-c", "sleep 30 & exit 1"], "permissions": {"tools": ["sleep"]}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := profile.LoadFile(profPath)
		if err != nil {
			t.Fatal(err)
		}
		mgr, err := NewManager(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.CloseStore()

		_, err = mgr.Open(context.Background(), OpenOptions{
			Profile:   p,
			RequestID: "req-bg-fail",
		})
		if !errors.Is(err, ErrStartFailed) {
			t.Fatalf("expected ErrStartFailed when main command exits 1 with background child holding stdout, got %v", err)
		}
	})

	t.Run("deleted or modified profile does not leak bare secret in summary or text artifacts", func(t *testing.T) {
		for _, mode := range []string{"deleted", "modified"} {
			t.Run(mode, func(t *testing.T) {
				stateDir := t.TempDir()
				projectDir := t.TempDir()
				profPath := filepath.Join(projectDir, "kottos.profile.json")
				profJSON := `{
  "version": 1,
  "name": "prof-tamper",
  "command": ["sh", "-c", "echo boot $DEMO_TOKEN; printf 'a.log bare-marker-991\n' > \"$KOTTOS_ARTIFACTS/a.log\"; sleep 30"],
  "env": {"DEMO_TOKEN": "bare-marker-991"},
  "permissions": {"tools": ["sleep"]}
}`
				if err := os.WriteFile(profPath, []byte(profJSON), 0o644); err != nil {
					t.Fatal(err)
				}
				p, err := profile.LoadFile(profPath)
				if err != nil {
					t.Fatal(err)
				}
				mgr, err := NewManager(stateDir)
				if err != nil {
					t.Fatal(err)
				}
				defer mgr.CloseStore()

				openRes, err := mgr.Open(context.Background(), OpenOptions{Profile: p, RequestID: "req-tamper-" + mode})
				if err != nil {
					t.Fatalf("open: %v", err)
				}
				sessID := openRes.Session.ID
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) {
					if _, err := os.Stat(filepath.Join(openRes.Session.ArtifactsDir, "a.log")); err == nil {
						break
					}
					time.Sleep(20 * time.Millisecond)
				}

				if mode == "deleted" {
					if err := os.Remove(profPath); err != nil {
						t.Fatal(err)
					}
				} else {
					modified := strings.ReplaceAll(profJSON, "bare-marker-991", "different-value")
					if err := os.WriteFile(profPath, []byte(modified), 0o644); err != nil {
						t.Fatal(err)
					}
				}

				// Close must still stop the session and never persist the unredacted bare secret.
				closeRes, err := mgr.CloseWithOptions(sessID, CloseOptions{
					RequestID: "req-tamper-close-" + mode,
					Outcome:   "fail",
					Summary:   "used bare-marker-991",
				})
				if err != nil {
					t.Fatalf("close after %s profile: %v", mode, err)
				}
				if closeRes.Session.State != StateClosed {
					t.Fatalf("expected closed state, got %s", closeRes.Session.State)
				}
				if strings.Contains(closeRes.Session.Summary, "bare-marker-991") {
					t.Fatalf("session summary leaked secret: %q", closeRes.Session.Summary)
				}

				rep, err := mgr.Evidence(sessID)
				if err != nil {
					t.Fatalf("evidence: %v", err)
				}
				repJSON, _ := json.Marshal(rep)
				if strings.Contains(string(repJSON), "bare-marker-991") {
					t.Fatalf("report leaked secret: %s", string(repJSON))
				}
				if rep.ArtifactsCount != 0 {
					t.Fatalf("expected unverifiable a.log to be omitted, got artifacts=%+v", rep.Artifacts)
				}
				// session.log (already redacted at write time) remains available.
				logs, err := mgr.EvidenceLogs(sessID)
				if err != nil {
					t.Fatalf("evidence logs: %v", err)
				}
				if strings.Contains(logs, "bare-marker-991") || !strings.Contains(logs, redact.Placeholder) {
					t.Fatalf("unexpected logs: %q", logs)
				}
				// Explicitly adding a .log file must be refused with ErrRedactionUnavailable.
				extraLog := filepath.Join(t.TempDir(), "extra.log")
				if err := os.WriteFile(extraLog, []byte("bare-marker-991\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				if _, err := mgr.AddArtifacts(sessID, []string{extraLog}, ArtifactKindArtifact); !errors.Is(err, ErrRedactionUnavailable) {
					t.Fatalf("expected ErrRedactionUnavailable, got %v", err)
				}
			})
		}
	})

	t.Run("close as first command after TTL expiry counts evidence from expires_at", func(t *testing.T) {
		stateDir := t.TempDir()
		projectDir := t.TempDir()
		profPath := filepath.Join(projectDir, "kottos.profile.json")
		if err := os.WriteFile(profPath, []byte(`{"version": 1, "name": "late-close", "command": ["sh", "-c", "sleep 30"], "permissions": {"tools": ["sleep"]}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := profile.LoadFile(profPath)
		if err != nil {
			t.Fatal(err)
		}
		mgr, err := NewManager(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.CloseStore()

		openRes, err := mgr.Open(context.Background(), OpenOptions{
			Profile:     p,
			RequestID:   "req-late-close",
			TTL:         shortTTL,
			EvidenceTTL: 200 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		// Wait past both TTL and evidence TTL, then call Close as the VERY FIRST command.
		time.Sleep(time.Until(*openRes.Session.ExpiresAt) + 550*time.Millisecond)
		closeRes, err := mgr.CloseWithOptions(openRes.Session.ID, CloseOptions{RequestID: "req-late-close-1"})
		if err != nil {
			t.Fatalf("late close: %v", err)
		}
		if closeRes.Session.State != StateExpired || !closeRes.Session.EvidenceExpired {
			t.Fatalf("expected expired session and expired evidence on late close, got state=%s evidence_expired=%v", closeRes.Session.State, closeRes.Session.EvidenceExpired)
		}
	})

	t.Run("symlinks planted by sandbox cannot redirect host writes or read host files", func(t *testing.T) {
		stateDir := t.TempDir()
		projectDir := t.TempDir()
		outsideDir := t.TempDir()
		hostSecretFile := filepath.Join(outsideDir, "host-secret.txt")
		if err := os.WriteFile(hostSecretFile, []byte("host-only-data"), 0o600); err != nil {
			t.Fatal(err)
		}
		profPath := filepath.Join(projectDir, "kottos.profile.json")
		script := "ln -s " + outsideDir + " \"$KOTTOS_ARTIFACTS/screenshots\"; " +
			"ln -s " + filepath.Join(outsideDir, "planted") + " \"$KOTTOS_ARTIFACTS/run.bin\"; " +
			"ln -s " + hostSecretFile + " \"$KOTTOS_VOLUME/leak.txt\"; " +
			"sleep 30"
		profJSON := `{"version": 1, "name": "symlink-escape", "command": ["sh", "-c", ` + mustJSONString(t, script) + `], "permissions": {"tools": ["ln", "sleep"]}}`
		if err := os.WriteFile(profPath, []byte(profJSON), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := profile.LoadFile(profPath)
		if err != nil {
			t.Fatal(err)
		}
		mgr, err := NewManager(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.CloseStore()

		openRes, err := mgr.Open(context.Background(), OpenOptions{Profile: p, RequestID: "req-symlink"})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer func() { _, _ = mgr.Close(openRes.Session.ID, "cleanup") }()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Lstat(filepath.Join(openRes.Session.VolumeDir, "leak.txt")); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}

		// 1. Screenshot symlink planted at artifacts/screenshots must be rejected, nothing written outside.
		shot := filepath.Join(t.TempDir(), "page.png")
		if err := os.WriteFile(shot, []byte("\x89PNG\r\n\x1a\ndata"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.AddArtifacts(openRes.Session.ID, []string{shot}, ArtifactKindScreenshot); !errors.Is(err, ErrInvalidArtifact) {
			t.Fatalf("expected ErrInvalidArtifact when screenshots is a symlink, got %v", err)
		}
		if _, err := os.Stat(filepath.Join(outsideDir, "page.png")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("screenshot escaped to outsideDir!")
		}

		// 2. Artifact symlink planted at artifacts/run.bin must NOT write to outsideDir/planted.
		runBin := filepath.Join(t.TempDir(), "run.bin")
		if err := os.WriteFile(runBin, []byte("bin-data"), 0o644); err != nil {
			t.Fatal(err)
		}
		added, err := mgr.AddArtifacts(openRes.Session.ID, []string{runBin}, ArtifactKindArtifact)
		if err != nil {
			t.Fatalf("attach run.bin should safely allocate unique file inside root, got %v", err)
		}
		if len(added) != 1 || added[0].Path == "run.bin" {
			t.Fatalf("expected unique non-symlink path, got %+v", added)
		}
		if _, err := os.Stat(filepath.Join(outsideDir, "planted")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("artifact write followed symlink to outsideDir/planted!")
		}

		// 3. Symlink inside KOTTOS_VOLUME pointing to host file must be rejected.
		if _, err := mgr.AddArtifacts(openRes.Session.ID, []string{filepath.Join(openRes.Session.VolumeDir, "leak.txt")}, ArtifactKindArtifact); !errors.Is(err, ErrInvalidArtifact) {
			t.Fatalf("expected ErrInvalidArtifact for escaping symlink in KOTTOS_VOLUME, got %v", err)
		}
	})

	t.Run("full log drained on high-volume failure under CPU limit", func(t *testing.T) {
		stateDir := t.TempDir()
		projectDir := t.TempDir()
		profPath := filepath.Join(projectDir, "kottos.profile.json")
		script := "i=0; while [ $i -lt 3000 ]; do echo \"line-$i\"; i=$((i+1)); done; echo FINAL-ERROR; exit 1"
		profWithCPU := `{"version": 1, "name": "burst-fail", "command": ["sh", "-c", ` + mustJSONString(t, script) + `], "permissions": {"resources": {"cpus": 0.25}}}`
		if err := os.WriteFile(profPath, []byte(profWithCPU), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := profile.LoadFile(profPath)
		if err != nil {
			t.Fatal(err)
		}
		mgr, err := NewManager(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.CloseStore()

		res, err := mgr.Open(context.Background(), OpenOptions{
			Profile:   p,
			Policy:    &sandbox.Policy{Version: sandbox.PolicyVersion, Resources: profile.Resources{CPUs: 1}},
			RequestID: "req-burst-fail",
		})
		if errors.Is(err, sandbox.ErrUnavailable) {
			// Fallback without cgroup limit if host lacks delegated cpu controller.
			profNoCPU := `{"version": 1, "name": "burst-fail", "command": ["sh", "-c", ` + mustJSONString(t, script) + `]}`
			if err := os.WriteFile(profPath, []byte(profNoCPU), 0o644); err != nil {
				t.Fatal(err)
			}
			p, err = profile.LoadFile(profPath)
			if err != nil {
				t.Fatal(err)
			}
			res, err = mgr.Open(context.Background(), OpenOptions{Profile: p, RequestID: "req-burst-fail-nocpu"})
		}
		if err != nil {
			if !errors.Is(err, ErrStartFailed) {
				t.Fatalf("expected ErrStartFailed, got %v", err)
			}
			if !strings.Contains(err.Error(), "FINAL-ERROR") {
				t.Fatalf("expected FINAL-ERROR in drained log tail, got: %v", err)
			}
			return
		}
		// Under low CPU quota the 3000-line burst outlives the 150ms open grace window;
		// wait for the process to exit and confirm all 3001 lines including FINAL-ERROR were drained.
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			s, gerr := mgr.Get(res.Session.ID)
			if gerr != nil {
				t.Fatalf("get session: %v", gerr)
			}
			if s.State == StateStopped {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		logs, lerr := mgr.EvidenceLogs(res.Session.ID)
		if lerr != nil {
			t.Fatalf("evidence logs: %v", lerr)
		}
		lines := strings.Count(logs, "\n")
		if lines != 3001 || !strings.Contains(logs, "FINAL-ERROR") {
			t.Fatalf("expected 3001 lines ending with FINAL-ERROR, got %d lines (has FINAL-ERROR=%v)", lines, strings.Contains(logs, "FINAL-ERROR"))
		}
	})

	t.Run("unremovable expired evidence does not block List or Open of other sessions", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses directory write permissions")
		}
		stateDir := t.TempDir()
		projectDir := t.TempDir()
		profPath := filepath.Join(projectDir, "kottos.profile.json")
		if err := os.WriteFile(profPath, []byte(`{"version": 1, "name": "unremovable", "command": ["sh", "-c", "sleep 30"], "permissions": {"tools": ["sleep"]}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := profile.LoadFile(profPath)
		if err != nil {
			t.Fatal(err)
		}
		mgr, err := NewManager(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.CloseStore()

		s1, err := mgr.Open(context.Background(), OpenOptions{Profile: p, RequestID: "req-unrem-1"})
		if err != nil {
			t.Fatalf("open 1: %v", err)
		}
		if _, err := mgr.CloseWithOptions(s1.Session.ID, CloseOptions{
			RequestID:   "req-unrem-close-1",
			EvidenceTTL: 100 * time.Millisecond,
		}); err != nil {
			t.Fatalf("close 1: %v", err)
		}
		time.Sleep(200 * time.Millisecond)

		evRoot := filepath.Join(stateDir, "evidence")
		if err := os.Chmod(evRoot, 0o500); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(evRoot, 0o755) }()

		// List must still succeed despite s1's unremovable evidence directory.
		if _, err := mgr.List(true); err != nil {
			t.Fatalf("List should not fail due to unremovable evidence of another session: %v", err)
		}
		// Accessing s1's evidence directly reports the cleanup error and leaves EvidenceExpired=false.
		if _, err := mgr.Evidence(s1.Session.ID); err == nil || errors.Is(err, ErrEvidenceExpired) {
			t.Fatalf("expected cleanup error (not ErrEvidenceExpired) while dir is unremovable, got %v", err)
		}
		// Restore permissions: next Evidence call finishes cleanup and returns ErrEvidenceExpired.
		if err := os.Chmod(evRoot, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.Evidence(s1.Session.ID); !errors.Is(err, ErrEvidenceExpired) {
			t.Fatalf("expected ErrEvidenceExpired after permissions restored, got %v", err)
		}
	})

	t.Run("symlinked StateDir still blocks escaping symlink in KOTTOS_VOLUME", func(t *testing.T) {
		realState := t.TempDir()
		linkParent := t.TempDir()
		stateLink := filepath.Join(linkParent, "state-link")
		if err := os.Symlink(realState, stateLink); err != nil {
			t.Fatal(err)
		}

		projectDir := t.TempDir()
		outsideDir := t.TempDir()
		outsideHost := filepath.Join(outsideDir, "host-only.bin")
		if err := os.WriteFile(outsideHost, []byte("SECRET-HOST-FILE-CONTENT"), 0o600); err != nil {
			t.Fatal(err)
		}

		profPath := filepath.Join(projectDir, "kottos.profile.json")
		script := "ln -s " + outsideHost + " \"$KOTTOS_VOLUME/escape.bin\"; " +
			"ln -s " + outsideDir + " \"$KOTTOS_VOLUME/wyniki\"; sleep 30"
		profJSON := `{"version": 1, "name": "symlink-statedir", "command": ["sh", "-c", ` + mustJSONString(t, script) + `], "permissions": {"tools": ["ln", "sleep"]}}`
		if err := os.WriteFile(profPath, []byte(profJSON), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := profile.LoadFile(profPath)
		if err != nil {
			t.Fatal(err)
		}

		mgr, err := NewManager(stateLink)
		if err != nil {
			t.Fatalf("NewManager(stateLink): %v", err)
		}
		defer mgr.CloseStore()

		openRes, err := mgr.Open(context.Background(), OpenOptions{Profile: p, RequestID: "req-symlink-statedir"})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer func() { _, _ = mgr.Close(openRes.Session.ID, "cleanup") }()

		realDirLink := filepath.Join(openRes.Session.VolumeDir, "wyniki")
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Lstat(realDirLink); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}

		// Both direct symlink leaf and intermediate symlinked parent dir under symlinked StateDir must be rejected.
		viaLink := filepath.Join(stateLink, "volumes", openRes.Session.ID, "escape.bin")
		if _, err := mgr.AddArtifacts(openRes.Session.ID, []string{viaLink}, ArtifactKindArtifact); !errors.Is(err, ErrInvalidArtifact) {
			t.Fatalf("expected ErrInvalidArtifact via symlinked StateDir, got %v", err)
		}
		viaIntermediateDir := filepath.Join(stateLink, "volumes", openRes.Session.ID, "wyniki", "host-only.bin")
		if _, err := mgr.AddArtifacts(openRes.Session.ID, []string{viaIntermediateDir}, ArtifactKindArtifact); !errors.Is(err, ErrInvalidArtifact) {
			t.Fatalf("expected ErrInvalidArtifact via symlinked intermediate dir under symlinked StateDir, got %v", err)
		}
	})

	t.Run("TOCTOU symlink swap race during export and attach never leaks host file", func(t *testing.T) {
		stateDir := t.TempDir()
		projectDir := t.TempDir()
		hostMarker := "HOST-SECRET-TOCTOU-998877"
		outsideHost := filepath.Join(t.TempDir(), "host-secret.bin")
		if err := os.WriteFile(outsideHost, []byte(hostMarker), 0o600); err != nil {
			t.Fatal(err)
		}

		// Rapidly alternate x.bin in both KOTTOS_ARTIFACTS and KOTTOS_VOLUME between a regular file and a symlink to outsideHost.
		script := "while true; do " +
			"rm -f \"$KOTTOS_ARTIFACTS/x.bin\" \"$KOTTOS_VOLUME/x.bin\"; " +
			"printf 'safe' > \"$KOTTOS_ARTIFACTS/x.bin\"; printf 'safe' > \"$KOTTOS_VOLUME/x.bin\"; " +
			"rm -f \"$KOTTOS_ARTIFACTS/x.bin\" \"$KOTTOS_VOLUME/x.bin\"; " +
			"ln -s " + outsideHost + " \"$KOTTOS_ARTIFACTS/x.bin\"; ln -s " + outsideHost + " \"$KOTTOS_VOLUME/x.bin\"; " +
			"done"
		profPath := filepath.Join(projectDir, "kottos.profile.json")
		profJSON := `{"version": 1, "name": "toctou-swap", "command": ["sh", "-c", ` + mustJSONString(t, script) + `], "permissions": {"tools": ["rm", "ln"]}}`
		if err := os.WriteFile(profPath, []byte(profJSON), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := profile.LoadFile(profPath)
		if err != nil {
			t.Fatal(err)
		}

		mgr, err := NewManager(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.CloseStore()

		openRes, err := mgr.Open(context.Background(), OpenOptions{Profile: p, RequestID: "req-toctou"})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer func() { _, _ = mgr.Close(openRes.Session.ID, "cleanup") }()

		volTarget := filepath.Join(openRes.Session.VolumeDir, "x.bin")
		for i := 0; i < 40; i++ {
			// Repeatedly attach from volume while sandbox swaps it.
			if added, err := mgr.AddArtifacts(openRes.Session.ID, []string{volTarget}, ArtifactKindArtifact); err == nil {
				for _, a := range added {
					data, rerr := os.ReadFile(filepath.Join(openRes.Session.ArtifactsDir, filepath.FromSlash(a.Path)))
					if rerr == nil && strings.Contains(string(data), hostMarker) {
						t.Fatalf("AddArtifacts leaked host file content on iteration %d!", i)
					}
				}
			}
			// Repeatedly export while sandbox swaps KOTTOS_ARTIFACTS/x.bin.
			outDir := filepath.Join(t.TempDir(), "exp")
			if res, err := mgr.ExportEvidence(openRes.Session.ID, outDir); err == nil {
				for _, a := range res.Report.Artifacts {
					data, rerr := os.ReadFile(filepath.Join(outDir, "artifacts", filepath.FromSlash(a.Path)))
					if rerr != nil {
						t.Fatalf("report listed %s but exported file missing: %v", a.Path, rerr)
					}
					if strings.Contains(string(data), hostMarker) {
						t.Fatalf("ExportEvidence leaked host file content on iteration %d!", i)
					}
					sum := sha256.Sum256(data)
					if int64(len(data)) != a.SizeBytes || hex.EncodeToString(sum[:]) != a.SHA256 {
						t.Fatalf("report metadata mismatch for %s on iteration %d", a.Path, i)
					}
				}
			}
		}
	})

	t.Run("secret marker in artifact filename or directory is omitted and rejected", func(t *testing.T) {
		stateDir := t.TempDir()
		projectDir := t.TempDir()
		secretMarker := "secret-filename-marker-444"
		profPath := filepath.Join(projectDir, "kottos.profile.json")
		script := "printf 'ok' > \"$KOTTOS_ARTIFACTS/clean.png\"; " +
			"printf 'bad' > \"$KOTTOS_ARTIFACTS/shot-" + secretMarker + ".png\"; " +
			"mkdir -p \"$KOTTOS_ARTIFACTS/dir-" + secretMarker + "\"; " +
			"printf 'bad2' > \"$KOTTOS_ARTIFACTS/dir-" + secretMarker + "/out.bin\"; sleep 30"
		profJSON := `{
  "version": 1,
  "name": "secret-filename",
  "command": ["sh", "-c", ` + mustJSONString(t, script) + `],
  "env": {"TEST_TOKEN": "` + secretMarker + `"},
  "permissions": {"tools": ["mkdir", "sleep"]}
}`
		if err := os.WriteFile(profPath, []byte(profJSON), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := profile.LoadFile(profPath)
		if err != nil {
			t.Fatal(err)
		}
		mgr, err := NewManager(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.CloseStore()

		openRes, err := mgr.Open(context.Background(), OpenOptions{Profile: p, RequestID: "req-secret-fname"})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer func() { _, _ = mgr.Close(openRes.Session.ID, "cleanup") }()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(filepath.Join(openRes.Session.ArtifactsDir, "dir-"+secretMarker, "out.bin")); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}

		rep, err := mgr.Evidence(openRes.Session.ID)
		if err != nil {
			t.Fatalf("evidence: %v", err)
		}
		repJSON, _ := json.Marshal(rep)
		if strings.Contains(string(repJSON), secretMarker) {
			t.Fatalf("report leaked secret in artifact path/name: %s", string(repJSON))
		}
		if rep.ArtifactsCount != 1 || rep.Artifacts[0].Path != "clean.png" {
			t.Fatalf("expected only clean.png, got %+v", rep.Artifacts)
		}

		outArchive := filepath.Join(t.TempDir(), "bundle.tar.gz")
		if _, err := mgr.ExportEvidence(openRes.Session.ID, outArchive); err != nil {
			t.Fatalf("export tar.gz: %v", err)
		}
		for name := range listTarGzEntries(t, outArchive) {
			if strings.Contains(name, secretMarker) {
				t.Fatalf("tar.gz leaked secret in entry name: %s", name)
			}
		}

		badAttach := filepath.Join(t.TempDir(), "shot-"+secretMarker+".png")
		if err := os.WriteFile(badAttach, []byte("png"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.AddArtifacts(openRes.Session.ID, []string{badAttach}, ArtifactKindScreenshot); !errors.Is(err, ErrInvalidArtifact) {
			t.Fatalf("expected ErrInvalidArtifact for secret in attached filename, got %v", err)
		}
	})

	t.Run("deleted or modified profile neutralizes artifact filenames and directories across evidence, export, and add", func(t *testing.T) {
		for _, mode := range []string{"deleted", "modified"} {
			t.Run(mode, func(t *testing.T) {
				stateDir := t.TempDir()
				projectDir := t.TempDir()
				secretMarker := "bare-fname-marker-991"
				profPath := filepath.Join(projectDir, "kottos.profile.json")
				script := "printf 'png1' > \"$KOTTOS_ARTIFACTS/shot-" + secretMarker + ".png\"; " +
					"mkdir -p \"$KOTTOS_ARTIFACTS/dir-" + secretMarker + "\"; " +
					"printf 'bin1' > \"$KOTTOS_ARTIFACTS/dir-" + secretMarker + "/data." + secretMarker + "\"; sleep 30"
				profJSON := `{
  "version": 1,
  "name": "tamper-fname",
  "command": ["sh", "-c", ` + mustJSONString(t, script) + `],
  "env": {"TEST_TOKEN": "` + secretMarker + `"},
  "permissions": {"tools": ["mkdir", "sleep"]}
}`
				if err := os.WriteFile(profPath, []byte(profJSON), 0o644); err != nil {
					t.Fatal(err)
				}
				p, err := profile.LoadFile(profPath)
				if err != nil {
					t.Fatal(err)
				}
				mgr, err := NewManager(stateDir)
				if err != nil {
					t.Fatal(err)
				}
				defer mgr.CloseStore()

				openRes, err := mgr.Open(context.Background(), OpenOptions{Profile: p, RequestID: "req-tamper-fname-" + mode})
				if err != nil {
					t.Fatalf("open: %v", err)
				}
				defer func() { _, _ = mgr.Close(openRes.Session.ID, "cleanup") }()

				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) {
					if _, err := os.Stat(filepath.Join(openRes.Session.ArtifactsDir, "dir-"+secretMarker, "data."+secretMarker)); err == nil {
						break
					}
					time.Sleep(20 * time.Millisecond)
				}

				if mode == "deleted" {
					if err := os.Remove(profPath); err != nil {
						t.Fatal(err)
					}
				} else {
					modified := strings.ReplaceAll(profJSON, secretMarker, "changed-token-value")
					if err := os.WriteFile(profPath, []byte(modified), 0o644); err != nil {
						t.Fatal(err)
					}
				}

				// AddArtifacts with secret in filename must neutralize the stored/returned name.
				addFile := filepath.Join(t.TempDir(), "add-"+secretMarker+".png")
				if err := os.WriteFile(addFile, []byte("png2"), 0o644); err != nil {
					t.Fatal(err)
				}
				added, err := mgr.AddArtifacts(openRes.Session.ID, []string{addFile}, ArtifactKindScreenshot)
				if err != nil {
					t.Fatalf("AddArtifacts: %v", err)
				}
				addedJSON, _ := json.Marshal(added)
				if strings.Contains(string(addedJSON), secretMarker) {
					t.Fatalf("AddArtifacts leaked secret in returned name: %s", string(addedJSON))
				}

				// Evidence report must preserve non-text artifacts under neutral names with zero secret leakage.
				rep, err := mgr.Evidence(openRes.Session.ID)
				if err != nil {
					t.Fatalf("Evidence: %v", err)
				}
				repJSON, _ := json.Marshal(rep)
				if strings.Contains(string(repJSON), secretMarker) {
					t.Fatalf("Evidence report leaked secret: %s", string(repJSON))
				}
				if rep.ArtifactsCount != 3 || rep.ScreenshotsCount != 2 {
					t.Fatalf("expected 3 artifacts (2 screenshots), got %d (%d screenshots): %+v", rep.ArtifactsCount, rep.ScreenshotsCount, rep.Artifacts)
				}

				// Export to dir and tar.gz must use the exact same neutral paths and never leak the secret.
				outDir := filepath.Join(t.TempDir(), "exp-dir")
				dirRes, err := mgr.ExportEvidence(openRes.Session.ID, outDir)
				if err != nil {
					t.Fatalf("ExportEvidence(dir): %v", err)
				}
				dirReportBytes, err := os.ReadFile(filepath.Join(outDir, "report.json"))
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(dirReportBytes), secretMarker) {
					t.Fatalf("exported dir report.json leaked secret: %s", string(dirReportBytes))
				}
				for _, a := range dirRes.Report.Artifacts {
					if _, err := os.Stat(filepath.Join(outDir, "artifacts", filepath.FromSlash(a.Path))); err != nil {
						t.Fatalf("missing exported neutral artifact %s: %v", a.Path, err)
					}
				}

				outTar := filepath.Join(t.TempDir(), "exp.tar.gz")
				if _, err := mgr.ExportEvidence(openRes.Session.ID, outTar); err != nil {
					t.Fatalf("ExportEvidence(tar.gz): %v", err)
				}
				for name := range listTarGzEntries(t, outTar) {
					if strings.Contains(name, secretMarker) {
						t.Fatalf("tar.gz entry leaked secret: %s", name)
					}
				}

				// Rejected .log and missing .png with secret in path must NOT leak the secret in error text.
				badLog := filepath.Join(t.TempDir(), "trace-"+secretMarker+".log")
				if err := os.WriteFile(badLog, []byte("bare "+secretMarker+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				_, err = mgr.AddArtifacts(openRes.Session.ID, []string{badLog}, ArtifactKindArtifact)
				if !errors.Is(err, ErrRedactionUnavailable) {
					t.Fatalf("expected ErrRedactionUnavailable, got %v", err)
				}
				if strings.Contains(err.Error(), secretMarker) {
					t.Fatalf("redaction_unavailable error leaked secret path: %v", err)
				}

				missingPNG := filepath.Join(t.TempDir(), "missing-"+secretMarker+".png")
				_, err = mgr.AddArtifacts(openRes.Session.ID, []string{missingPNG}, ArtifactKindScreenshot)
				if !errors.Is(err, ErrInvalidArtifact) {
					t.Fatalf("expected ErrInvalidArtifact for missing png, got %v", err)
				}
				if strings.Contains(err.Error(), secretMarker) {
					t.Fatalf("missing png error leaked secret path: %v", err)
				}

				// close --screenshot trace.txt with bare secret must still stop session and omit the text file.
				traceTxt := filepath.Join(t.TempDir(), "trace.txt")
				if err := os.WriteFile(traceTxt, []byte("secret: "+secretMarker+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				closeRes, err := mgr.CloseWithOptions(openRes.Session.ID, CloseOptions{
					RequestID:   "req-close-txt-shot-" + mode,
					Screenshots: []string{traceTxt},
				})
				if err != nil || closeRes.Session.State != StateClosed {
					t.Fatalf("close with text screenshot failed: err=%v res=%+v", err, closeRes)
				}
				afterCloseDir := filepath.Join(t.TempDir(), "after-close")
				afterRes, err := mgr.ExportEvidence(openRes.Session.ID, afterCloseDir)
				if err != nil {
					t.Fatalf("ExportEvidence after close: %v", err)
				}
				if afterRes.Report.ArtifactsCount != 3 {
					t.Fatalf("expected text screenshot to be omitted (still 3 artifacts), got %d: %+v", afterRes.Report.ArtifactsCount, afterRes.Report.Artifacts)
				}
				for _, a := range afterRes.Report.Artifacts {
					b, rerr := os.ReadFile(filepath.Join(afterCloseDir, "artifacts", filepath.FromSlash(a.Path)))
					if rerr == nil && strings.Contains(string(b), secretMarker) {
						t.Fatalf("exported artifact %s leaked secret content!", a.Path)
					}
				}
			})
		}
	})

	t.Run("unreadable artifact propagates permission error on Evidence and Export", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses file permissions")
		}
		stateDir := t.TempDir()
		projectDir := t.TempDir()
		profPath := filepath.Join(projectDir, "kottos.profile.json")
		if err := os.WriteFile(profPath, []byte(`{"version": 1, "name": "perm-err", "command": ["sh", "-c", "printf 'x' > \"$KOTTOS_ARTIFACTS/locked.bin\"; sleep 30"], "permissions": {"tools": ["sleep"]}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := profile.LoadFile(profPath)
		if err != nil {
			t.Fatal(err)
		}
		mgr, err := NewManager(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.CloseStore()

		openRes, err := mgr.Open(context.Background(), OpenOptions{Profile: p, RequestID: "req-perm-err"})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer func() { _, _ = mgr.Close(openRes.Session.ID, "cleanup") }()

		locked := filepath.Join(openRes.Session.ArtifactsDir, "locked.bin")
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(locked); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err := os.Chmod(locked, 0o000); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(locked, 0o600) }()

		if _, err := mgr.Evidence(openRes.Session.ID); err == nil {
			t.Fatalf("expected permission error on Evidence for unreadable artifact")
		}
		if _, err := mgr.ExportEvidence(openRes.Session.ID, filepath.Join(t.TempDir(), "exp")); err == nil {
			t.Fatalf("expected permission error on ExportEvidence for unreadable artifact")
		}
	})
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func listTarGzEntries(t *testing.T, path string) map[string]bool {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	entries := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		entries[hdr.Name] = true
	}
	return entries
}
