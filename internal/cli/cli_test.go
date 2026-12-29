package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := RunContext(context.Background(), args, IO{Out: &out, Err: &errBuf})
	return code, out.String(), errBuf.String()
}

func TestCLIOpenStatusCloseJSONAndText(t *testing.T) {
	stateDir := t.TempDir()
	profilePath := filepath.Join("..", "..", "examples", "hello-app", "kottos.profile.json")

	// Open with JSON output and explicit request_id.
	code, stdout, stderr := runCLI("open", profilePath, "--state-dir", stateDir, "--request-id", "req-cli-1", "--json")
	if code != 0 {
		t.Fatalf("open failed (code=%d)\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}

	var openResp jsonEnvelope
	if err := json.Unmarshal([]byte(stdout), &openResp); err != nil {
		t.Fatalf("decode open JSON: %v\n%s", err, stdout)
	}
	if !openResp.OK || openResp.RequestID != "req-cli-1" || openResp.Session == nil {
		t.Fatalf("unexpected open response: %+v", openResp)
	}
	sessionID := openResp.Session.ID
	t.Cleanup(func() {
		_, _, _ = runCLI("close", sessionID, "--state-dir", stateDir)
	})

	// Status in text mode.
	code, stdout, stderr = runCLI("status", "--state-dir", stateDir, "--request-id", "req-cli-2")
	if code != 0 {
		t.Fatalf("status text failed (code=%d): %s", code, stderr)
	}
	if !strings.Contains(stdout, sessionID) || !strings.Contains(stdout, "req-cli-2") {
		t.Fatalf("unexpected status text output:\n%s", stdout)
	}

	// Status for single session in JSON mode.
	code, stdout, stderr = runCLI("status", sessionID, "--state-dir", stateDir, "--json")
	if code != 0 {
		t.Fatalf("status json failed (code=%d): %s", code, stderr)
	}
	var statusResp jsonEnvelope
	if err := json.Unmarshal([]byte(stdout), &statusResp); err != nil {
		t.Fatalf("decode status JSON: %v\n%s", err, stdout)
	}
	if !statusResp.OK || statusResp.RequestID == "" || statusResp.Session == nil || statusResp.Session.State != "running" {
		t.Fatalf("unexpected status response: %+v", statusResp)
	}

	// Close in JSON mode.
	code, stdout, stderr = runCLI("close", sessionID, "--state-dir", stateDir, "--request-id", "req-cli-3", "--json")
	if code != 0 {
		t.Fatalf("close failed (code=%d)\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	var closeResp jsonEnvelope
	if err := json.Unmarshal([]byte(stdout), &closeResp); err != nil {
		t.Fatalf("decode close JSON: %v\n%s", err, stdout)
	}
	if !closeResp.OK || closeResp.RequestID != "req-cli-3" || closeResp.Session == nil || closeResp.Session.State != "closed" {
		t.Fatalf("unexpected close response: %+v", closeResp)
	}
}

func TestCLIRejectsUnsupportedProfileVersion(t *testing.T) {
	dir := t.TempDir()
	badProfile := filepath.Join(dir, "unsupported.profile.json")
	if err := os.WriteFile(badProfile, []byte(`{"version": 99, "name": "future", "command": ["echo", "hi"]}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Text mode error.
	code, _, stderr := runCLI("open", badProfile, "--state-dir", dir, "--request-id", "req-bad-text")
	if code == 0 {
		t.Fatalf("expected non-zero exit code for unsupported profile version")
	}
	if !strings.Contains(stderr, "unsupported_profile_version") || !strings.Contains(stderr, "supported: 1") || !strings.Contains(stderr, "req-bad-text") {
		t.Fatalf("unexpected stderr:\n%s", stderr)
	}

	// JSON mode error.
	code, stdout, _ := runCLI("open", badProfile, "--state-dir", dir, "--request-id", "req-bad-json", "--json")
	if code == 0 {
		t.Fatalf("expected non-zero exit code for unsupported profile version in json mode")
	}
	var errResp jsonEnvelope
	if err := json.Unmarshal([]byte(stdout), &errResp); err != nil {
		t.Fatalf("decode error JSON: %v\n%s", err, stdout)
	}
	if errResp.OK || errResp.RequestID != "req-bad-json" || errResp.Error == nil || errResp.Error.Code != "unsupported_profile_version" {
		t.Fatalf("unexpected error response: %+v", errResp)
	}
}
