package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCLIEvidenceLifecyclePassFailExportAndExpiry(t *testing.T) {
	stateDir := t.TempDir()
	projectDir := t.TempDir()
	profPath := filepath.Join(projectDir, "kottos.profile.json")
	if err := os.WriteFile(profPath, []byte(`{
  "version": 1,
  "name": "cli-evidence",
  "command": ["sh", "-c", "echo started API_KEY=fake-cli-secret-111; sleep 30"],
  "permissions": {"tools": ["sleep"]}
}`), 0o644); err != nil {
		t.Fatal(err)
	}

	shotPath := filepath.Join(t.TempDir(), "screen.png")
	if err := os.WriteFile(shotPath, []byte("\x89PNG\r\n\x1a\ncli-shot"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Passing run: open -> add screenshot -> close --result pass -> evidence show/logs/export.
	code, stdout, stderr := runCLI("open", profPath, "--state-dir", stateDir, "--request-id", "req-cli-pass", "--json")
	if code != 0 {
		t.Fatalf("open failed: %s\n%s", stdout, stderr)
	}
	var openEnv jsonEnvelope
	if err := json.Unmarshal([]byte(stdout), &openEnv); err != nil {
		t.Fatal(err)
	}
	passID := openEnv.Session.ID

	// Attach screenshot via `evidence add`.
	code, stdout, stderr = runCLI("evidence", "add", passID, shotPath, "--kind", "screenshot", "--state-dir", stateDir, "--json")
	if code != 0 {
		t.Fatalf("evidence add failed: %s\n%s", stdout, stderr)
	}

	code, stdout, stderr = runCLI("close", passID, "--result", "pass", "--summary", "ok token=fake-cli-secret-222", "--state-dir", stateDir, "--json")
	if code != 0 {
		t.Fatalf("close failed: %s\n%s", stdout, stderr)
	}

	// Evidence show in JSON.
	code, stdout, stderr = runCLI("evidence", passID, "--state-dir", stateDir, "--json")
	if code != 0 {
		t.Fatalf("evidence show failed: %s\n%s", stdout, stderr)
	}
	if strings.Contains(stdout, "fake-cli-secret-111") || strings.Contains(stdout, "fake-cli-secret-222") {
		t.Fatalf("evidence JSON leaked secret:\n%s", stdout)
	}
	var evEnv jsonEnvelope
	if err := json.Unmarshal([]byte(stdout), &evEnv); err != nil {
		t.Fatal(err)
	}
	if !evEnv.OK || evEnv.Evidence == nil || evEnv.Evidence.Outcome != "passed" || evEnv.Evidence.ScreenshotsCount != 1 {
		t.Fatalf("unexpected evidence response: %+v", evEnv)
	}

	// Evidence logs in text mode.
	code, stdout, stderr = runCLI("evidence", "logs", passID, "--state-dir", stateDir)
	if code != 0 {
		t.Fatalf("evidence logs failed: %s", stderr)
	}
	if strings.Contains(stdout, "fake-cli-secret-111") {
		t.Fatalf("evidence logs leaked secret:\n%s", stdout)
	}

	// Evidence export to directory.
	outDir := filepath.Join(t.TempDir(), "exported")
	code, stdout, stderr = runCLI("evidence", "export", passID, "--out", outDir, "--state-dir", stateDir, "--json")
	if code != 0 {
		t.Fatalf("evidence export failed: %s\n%s", stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(outDir, "report.json")); err != nil {
		t.Fatalf("missing exported report.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "artifacts", "screenshots", "screen.png")); err != nil {
		t.Fatalf("missing exported screenshot: %v", err)
	}

	// 2. Failing run with short evidence TTL -> retrieve -> wait -> confirm evidence_expired.
	code, stdout, stderr = runCLI("open", profPath, "--state-dir", stateDir, "--request-id", "req-cli-fail", "--json")
	if code != 0 {
		t.Fatalf("open 2 failed: %s\n%s", stdout, stderr)
	}
	var openEnv2 jsonEnvelope
	if err := json.Unmarshal([]byte(stdout), &openEnv2); err != nil {
		t.Fatal(err)
	}
	failID := openEnv2.Session.ID

	code, stdout, stderr = runCLI("close", failID, "--result", "fail", "--screenshot", shotPath, "--evidence-ttl", "200ms", "--state-dir", stateDir, "--json")
	if code != 0 {
		t.Fatalf("close 2 failed: %s\n%s", stdout, stderr)
	}

	// Available immediately after close.
	code, stdout, _ = runCLI("evidence", failID, "--state-dir", stateDir, "--json")
	if code != 0 {
		t.Fatalf("expected evidence to be available immediately after close: %s", stdout)
	}

	// Expired after retention window.
	time.Sleep(300 * time.Millisecond)
	code, stdout, _ = runCLI("evidence", failID, "--state-dir", stateDir, "--json")
	if code == 0 {
		t.Fatalf("expected non-zero exit after evidence expiry, got:\n%s", stdout)
	}
	var errEnv jsonEnvelope
	if err := json.Unmarshal([]byte(stdout), &errEnv); err != nil {
		t.Fatal(err)
	}
	if errEnv.Error == nil || errEnv.Error.Code != "evidence_expired" {
		t.Fatalf("expected evidence_expired error code, got: %+v", errEnv)
	}
}

func TestCLIExitZeroWithBackgroundChildHoldingStdoutFailsImmediately(t *testing.T) {
	tmp := t.TempDir()
	kottosBin := filepath.Join(tmp, "kottos")
	build := exec.Command("go", "build", "-o", kottosBin, "../../cmd/kottos")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build kottos: %v\n%s", err, out)
	}

	stateDir := t.TempDir()
	projectDir := t.TempDir()
	profPath := filepath.Join(projectDir, "kottos.profile.json")
	if err := os.WriteFile(profPath, []byte(`{
  "version": 1,
  "name": "bg-exit0",
  "command": ["sh", "-c", "sleep 60 & exit 0"],
  "permissions": {"tools": ["sleep"]}
}`), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := exec.Command(kottosBin, "open", profPath, "--state-dir", stateDir, "--request-id", "req-bg-exit0", "--json").CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit for 'sleep 60 & exit 0', got success:\n%s", string(out))
	}
	var env jsonEnvelope
	if uerr := json.Unmarshal(out, &env); uerr != nil {
		t.Fatalf("decode error json: %v\n%s", uerr, string(out))
	}
	if env.Error == nil || env.Error.Code != "start_failed" {
		t.Fatalf("expected start_failed error code, got: %+v", env)
	}
}
