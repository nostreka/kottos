package session

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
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

	// App emits fake secrets on stdout/stderr, writes an artifact to $KOTTOS_ARTIFACTS, and sleeps.
	script := `
echo "booting with raw env secret: $DEMO_API_TOKEN"
echo "API_KEY=fake-secret-key-002"
echo "Authorization: Bearer fake-bearer-token-003" >&2
echo "db=postgres://tester:fake-db-pass-004@localhost:5432/app"
printf "in-sandbox-result\n" > "$KOTTOS_ARTIFACTS/env-report.json"
sleep 30
`
	profPath := filepath.Join(projectDir, "kottos.profile.json")
	profJSON := `{
  "version": 1,
  "name": "evidence-demo",
  "command": ["sh", "-c", ` + mustJSONString(t, script) + `],
  "env": {
    "DEMO_API_TOKEN": "fake-env-literal-secret-001"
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

	// Wait briefly for the shell script to flush its log and write $KOTTOS_ARTIFACTS/env-report.json.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(openRes.Session.ArtifactsDir, "env-report.json")); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Prepare a PNG screenshot and a text log artifact containing a fake secret marker.
	tmpArtifacts := t.TempDir()
	pngBytes := []byte("\x89PNG\r\n\x1a\nfake-png-payload")
	shotPath := filepath.Join(tmpArtifacts, "page.png")
	if err := os.WriteFile(shotPath, pngBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	extraLogPath := filepath.Join(tmpArtifacts, "runner.log")
	if err := os.WriteFile(extraLogPath, []byte("step 1 ok\nSECRET_TOKEN=fake-artifact-secret-006\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	closeRes, err := mgr.CloseWithOptions(sessID, CloseOptions{
		RequestID:   "req-ev-close-pass",
		Outcome:     "pass",
		Summary:     "verified login with password=fake-summary-secret-005",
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
	if report.ScreenshotsCount != 1 || report.ArtifactsCount != 3 {
		t.Fatalf("expected 1 screenshot and 3 total artifacts, got screenshots=%d total=%d (%+v)", report.ScreenshotsCount, report.ArtifactsCount, report.Artifacts)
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
	if dirRes.Format != "dir" || dirRes.FilesCount != 5 {
		t.Fatalf("unexpected dir export result: %+v", dirRes)
	}
	gotPNG, err := os.ReadFile(filepath.Join(exportDir, "artifacts", "screenshots", "page.png"))
	if err != nil || !bytes.Equal(gotPNG, pngBytes) {
		t.Fatalf("exported PNG mismatch: err=%v len=%d", err, len(gotPNG))
	}
	exportedRunnerLog, err := os.ReadFile(filepath.Join(exportDir, "artifacts", "runner.log"))
	if err != nil {
		t.Fatalf("read exported runner.log: %v", err)
	}
	if strings.Contains(string(exportedRunnerLog), "fake-artifact-secret-006") {
		t.Fatalf("exported runner.log leaked secret:\n%s", string(exportedRunnerLog))
	}

	// Export to tar.gz archive.
	archivePath := filepath.Join(t.TempDir(), "bundle.tar.gz")
	tarRes, err := mgr.ExportEvidence(sessID, archivePath)
	if err != nil {
		t.Fatalf("export tar.gz: %v", err)
	}
	if tarRes.Format != "tar.gz" || tarRes.FilesCount != 5 {
		t.Fatalf("unexpected tar.gz export result: %+v", tarRes)
	}
	names := listTarGzEntries(t, archivePath)
	for _, want := range []string{"report.json", "session.log", "artifacts/env-report.json", "artifacts/runner.log", "artifacts/screenshots/page.png"} {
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
