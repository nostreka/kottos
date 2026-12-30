package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/nostreka/kottos/internal/sandbox"
)

func TestMain(m *testing.M) {
	sandbox.RunInit()
	runHostTestHelper()
	code := m.Run()
	if hostTestBinaries.dir != "" {
		_ = os.RemoveAll(hostTestBinaries.dir)
	}
	os.Exit(code)
}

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

func TestCLIStatusEmptySessionsJSON(t *testing.T) {
	stateDir := t.TempDir()

	code, stdout, stderr := runCLI("status", "--state-dir", stateDir, "--request-id", "req-empty-status", "--json")
	if code != 0 {
		t.Fatalf("status failed (code=%d): %s", code, stderr)
	}

	var raw map[string]any
	if err := json.Unmarshal([]byte(stdout), &raw); err != nil {
		t.Fatalf("decode status JSON: %v\n%s", err, stdout)
	}
	sessionsVal, exists := raw["sessions"]
	if !exists {
		t.Fatalf("expected \"sessions\" field in empty status --json output:\n%s", stdout)
	}
	sessionsSlice, ok := sessionsVal.([]any)
	if !ok || len(sessionsSlice) != 0 {
		t.Fatalf("expected \"sessions\" to be empty JSON array [], got %T (%v)", sessionsVal, sessionsVal)
	}

	// Non-status commands must not emit "sessions".
	code, versionOut, _ := runCLI("version", "--json")
	if code != 0 {
		t.Fatalf("version failed (code=%d)", code)
	}
	var versionRaw map[string]any
	if err := json.Unmarshal([]byte(versionOut), &versionRaw); err != nil {
		t.Fatalf("decode version JSON: %v", err)
	}
	if _, hasSessions := versionRaw["sessions"]; hasSessions {
		t.Fatalf("unexpected \"sessions\" field in version --json output:\n%s", versionOut)
	}
}

func TestCLISIGHUPDuringOpenCleansUp(t *testing.T) {
	tmp := t.TempDir()
	kottosBin := filepath.Join(tmp, "kottos")
	build := exec.Command("go", "build", "-o", kottosBin, "../../cmd/kottos")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build kottos: %v\n%s", err, out)
	}

	projectDir := t.TempDir()
	started := filepath.Join(projectDir, "started")
	marker := "KOTTOS_TEST_MARKER=" + projectDir
	profilePath := filepath.Join(projectDir, "hang.profile.json")
	profileJSON := `{
  "version": 1,
  "name": "hang-app",
  "command": ["sh", "-c", "echo yes > started; exec sleep 30"],
  "permissions": {"tools": ["sleep"]},
  "env": {"KOTTOS_TEST_MARKER": "` + projectDir + `"},
  "healthcheck": {"path": "/healthz", "timeout_seconds": 30}
}`
	if err := os.WriteFile(profilePath, []byte(profileJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	stateDir := filepath.Join(tmp, "state")
	cmd := exec.Command(kottosBin, "open", profilePath, "--state-dir", stateDir, "--request-id", "req-hup", "--json")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start kottos open: %v", err)
	}

	// Wait until the environment runs its command.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(started); err == nil && len(processesWithEnv(t, marker)) > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(processesWithEnv(t, marker)) == 0 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("environment did not start before timeout; output:\n%s", out.String())
	}

	// Send SIGHUP to kottos while it is waiting for the healthcheck.
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("send SIGHUP: %v", err)
	}

	waitErr := cmd.Wait()
	if waitErr == nil {
		t.Fatalf("expected non-zero exit after SIGHUP; output:\n%s", out.String())
	}

	// Verify the environment was cleaned up (no orphan).
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(processesWithEnv(t, marker)) > 0 {
		time.Sleep(25 * time.Millisecond)
	}
	if pids := processesWithEnv(t, marker); len(pids) > 0 {
		t.Fatalf("processes %v survived SIGHUP during open", pids)
	}

	// Verify no ghost session was left behind.
	code, statusOut, statusErr := runCLI("status", "--state-dir", stateDir, "--json")
	if code != 0 {
		t.Fatalf("status failed (code=%d): %s", code, statusErr)
	}
	var statusResp jsonEnvelope
	if err := json.Unmarshal([]byte(statusOut), &statusResp); err != nil {
		t.Fatalf("decode status JSON: %v\n%s", err, statusOut)
	}
	if statusResp.Sessions == nil || len(*statusResp.Sessions) != 0 {
		t.Fatalf("expected 0 sessions after SIGHUP cleanup, got: %s", statusOut)
	}
}

func processesWithEnv(t *testing.T, entry string) []string {
	t.Helper()
	paths, err := filepath.Glob("/proc/[0-9]*/environ")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err == nil && bytes.Contains(append([]byte{0}, data...), []byte("\x00"+entry+"\x00")) {
			found = append(found, path)
		}
	}
	return found
}

func TestCLIPermissions(t *testing.T) {
	stateDir, projectDir, private := t.TempDir(), t.TempDir(), t.TempDir()
	profilePath := filepath.Join(projectDir, "kottos.profile.json")
	profileJSON := `{"version": 1, "name": "asks", "command": ["sleep", "30"],
  "permissions": {"files": [{"path": "` + private + `"}]}}`
	if err := os.WriteFile(profilePath, []byte(profileJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	open := func(policy string) (int, jsonEnvelope) {
		t.Helper()
		if err := os.WriteFile(policyPath, []byte(policy), 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, _ := runCLI("open", profilePath, "--policy", policyPath, "--state-dir", stateDir, "--json")
		var resp jsonEnvelope
		if err := json.Unmarshal([]byte(stdout), &resp); err != nil {
			t.Fatalf("decode: %v\n%s", err, stdout)
		}
		return code, resp
	}

	for policy, want := range map[string]string{
		`{"version": 1}`:                    "permission_denied",
		`{"version": 2}`:                    "invalid_policy",
		`{"version": 1, "netwrok": "host"}`: "invalid_policy",
	} {
		if code, resp := open(policy); code == 0 || resp.Error == nil || resp.Error.Code != want {
			t.Fatalf("policy %s: expected %s, got %+v", policy, want, resp.Error)
		}
	}

	code, resp := open(`{"version": 1, "files": [{"path": "` + private + `"}]}`)
	if code != 0 || resp.Session == nil {
		t.Fatalf("granted open failed: %+v", resp.Error)
	}
	if code, _, stderr := runCLI("close", resp.Session.ID, "--state-dir", stateDir); code != 0 {
		t.Fatal(stderr)
	}
}

func TestCLIThreeParallelProcessesWithTwoSlotsAndReuse(t *testing.T) {
	tmp := t.TempDir()
	kottosBin := filepath.Join(tmp, "kottos")
	build := exec.Command("go", "build", "-o", kottosBin, "../../cmd/kottos")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build kottos: %v\n%s", err, out)
	}

	projectDir := filepath.Join(tmp, "project")
	if err := os.MkdirAll(projectDir, 0o755); err != nil {
		t.Fatal(err)
	}
	appBin := filepath.Join(projectDir, "hello-app")
	buildApp := exec.Command("go", "build", "-o", appBin, ".")
	buildApp.Dir = "../../examples/hello-app"
	if out, err := buildApp.CombinedOutput(); err != nil {
		t.Fatalf("build hello-app: %v\n%s", err, out)
	}
	profilePath := filepath.Join(projectDir, "kottos.profile.json")
	profileJSON := fmt.Sprintf(`{
  "version": 1,
  "name": "hello-bin",
  "command": [%q],
  "healthcheck": {"path": "/healthz", "timeout_seconds": 10}
}`, appBin)
	if err := os.WriteFile(profilePath, []byte(profileJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	stateDir := filepath.Join(tmp, "state")

	type procResult struct {
		exitCode int
		env      jsonEnvelope
		raw      string
	}
	results := make([]procResult, 3)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range 3 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			cmd := exec.Command(
				kottosBin, "open", profilePath,
				"--state-dir", stateDir,
				"--max-slots", "2",
				"--owner", fmt.Sprintf("cli-agent-%d", idx),
				"--ttl", "2m",
				"--request-id", fmt.Sprintf("req-proc-%d", idx),
				"--json",
			)
			out, err := cmd.Output()
			exitCode := 0
			if err != nil {
				var ee *exec.ExitError
				if !errors.As(err, &ee) {
					results[idx] = procResult{exitCode: -1, raw: err.Error()}
					return
				}
				exitCode = ee.ExitCode()
			}
			var env jsonEnvelope
			_ = json.Unmarshal(out, &env)
			results[idx] = procResult{exitCode: exitCode, env: env, raw: string(out)}
		}(i)
	}
	close(start)
	wg.Wait()

	var opened []jsonEnvelope
	var busyCount int
	for i, r := range results {
		if r.exitCode == 0 && r.env.OK && r.env.Session != nil {
			opened = append(opened, r.env)
			id := r.env.Session.ID
			t.Cleanup(func() {
				_ = exec.Command(kottosBin, "close", id, "--state-dir", stateDir).Run()
			})
			continue
		}
		if r.exitCode != 0 && !r.env.OK && r.env.Error != nil && r.env.Error.Code == "busy" {
			busyCount++
			continue
		}
		t.Fatalf("process %d unexpected result (exit=%d): %s", i, r.exitCode, r.raw)
	}

	if len(opened) != 2 || busyCount != 1 {
		t.Fatalf("expected 2 opened and 1 busy across 3 parallel CLI processes, got %d opened and %d busy", len(opened), busyCount)
	}

	s1, s2 := opened[0].Session, opened[1].Session
	if s1.Endpoint == s2.Endpoint || s1.VolumeDir == s2.VolumeDir || s1.Slot == s2.Slot {
		t.Fatalf("expected distinct endpoints, volumes, and slots: s1=%+v s2=%+v", s1, s2)
	}

	// Close one session via CLI and verify a 4th open reuses its slot.
	closeCmd := exec.Command(kottosBin, "close", s1.ID, "--state-dir", stateDir, "--json")
	if out, err := closeCmd.CombinedOutput(); err != nil {
		t.Fatalf("close %s failed: %v\n%s", s1.ID, err, out)
	}

	fourthCmd := exec.Command(
		kottosBin, "open", profilePath,
		"--state-dir", stateDir,
		"--max-slots", "2",
		"--owner", "cli-agent-4",
		"--request-id", "req-proc-4",
		"--json",
	)
	out, err := fourthCmd.Output()
	if err != nil {
		t.Fatalf("4th open failed: %v\n%s", err, out)
	}
	var fourth jsonEnvelope
	if err := json.Unmarshal(out, &fourth); err != nil {
		t.Fatalf("decode 4th open: %v\n%s", err, out)
	}
	if !fourth.OK || fourth.Session == nil || fourth.Session.Slot != s1.Slot {
		t.Fatalf("expected 4th open to reuse slot %d, got %+v", s1.Slot, fourth)
	}
	t.Cleanup(func() {
		_ = exec.Command(kottosBin, "close", fourth.Session.ID, "--state-dir", stateDir).Run()
	})
}

func TestCLIVersionAndProtocolCompatibility(t *testing.T) {
	code, stdout, stderr := runCLI("version", "--request-id", "req-ver-text")
	if code != 0 {
		t.Fatalf("version text failed (code=%d): %s", code, stderr)
	}
	if !strings.Contains(stdout, "protocol v1") || !strings.Contains(stdout, "profile contract v1") || !strings.Contains(stdout, "github.com/nostreka/kottos") {
		t.Fatalf("unexpected version text output:\n%s", stdout)
	}

	code, stdout, stderr = runCLI("version", "--require-protocol", "1", "--request-id", "req-ver-json", "--json")
	if code != 0 {
		t.Fatalf("version json failed (code=%d)\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	var okResp jsonEnvelope
	if err := json.Unmarshal([]byte(stdout), &okResp); err != nil {
		t.Fatalf("decode version JSON: %v\n%s", err, stdout)
	}
	if !okResp.OK || okResp.RequestID != "req-ver-json" || okResp.Build == nil {
		t.Fatalf("unexpected version response: %+v", okResp)
	}
	if okResp.Build.ProtocolVersion != 1 || okResp.Build.ProfileVersion != 1 || okResp.Build.SourceRepo != "github.com/nostreka/kottos" || okResp.Build.Commit == "" {
		t.Fatalf("unexpected build info: %+v", okResp.Build)
	}

	// Incompatible protocol in JSON mode.
	code, stdout, _ = runCLI("version", "--require-protocol", "2", "--request-id", "req-ver-bad", "--json")
	if code == 0 {
		t.Fatalf("expected non-zero exit code for incompatible protocol")
	}
	var badResp jsonEnvelope
	if err := json.Unmarshal([]byte(stdout), &badResp); err != nil {
		t.Fatalf("decode incompatible protocol JSON: %v\n%s", err, stdout)
	}
	if badResp.OK || badResp.RequestID != "req-ver-bad" || badResp.Error == nil || badResp.Error.Code != "incompatible_protocol" {
		t.Fatalf("unexpected incompatible protocol response: %+v", badResp)
	}

	// Incompatible protocol in text mode.
	code, _, stderr = runCLI("version", "--require-protocol", "99", "--request-id", "req-ver-bad-text")
	if code == 0 {
		t.Fatalf("expected non-zero exit code for incompatible protocol in text mode")
	}
	if !strings.Contains(stderr, "incompatible_protocol") {
		t.Fatalf("expected incompatible_protocol in stderr, got:\n%s", stderr)
	}

	// Invalid --require-protocol value.
	code, _, stderr = runCLI("version", "--require-protocol", "abc")
	if code == 0 || !strings.Contains(stderr, "invalid_arguments") {
		t.Fatalf("expected invalid_arguments for non-integer --require-protocol, got code=%d stderr=%s", code, stderr)
	}
}
