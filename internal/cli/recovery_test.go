package cli

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nostreka/kottos/internal/session"
)

// buildRecoveryProject returns the kottos binary and a profile whose first
// start hangs before the application serves its endpoint.
func buildRecoveryProject(t *testing.T) (kottos, projectDir, profilePath string) {
	t.Helper()
	projectDir = t.TempDir()
	kottos = filepath.Join(t.TempDir(), "kottos")
	for out, dir := range map[string]string{
		kottos:                                 "../../cmd/kottos",
		filepath.Join(projectDir, "hello-app"): "../../examples/hello-app",
	} {
		build := exec.Command("go", "build", "-o", out, ".")
		build.Dir = dir
		if output, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", dir, err, output)
		}
	}
	profilePath = filepath.Join(projectDir, "kottos.profile.json")
	data := `{
  "version": 1,
  "name": "recovery",
  "command": ["sh", "-c", "if [ ! -e started ]; then echo yes > started; sleep 30; fi; exec ./hello-app"],
  "permissions": {"tools": ["sleep"]},
  "healthcheck": {"path": "/healthz", "timeout_seconds": 20}
}`
	if err := os.WriteFile(profilePath, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	return kottos, projectDir, profilePath
}

func runJSON(t *testing.T, args ...string) jsonEnvelope {
	t.Helper()
	code, out, errOut := runCLI(append(args, "--json")...)
	var resp jsonEnvelope
	if err := json.Unmarshal([]byte(out), &resp); err != nil || code != 0 || !resp.OK {
		t.Fatalf("%v failed (code=%d): %s%s", args, code, out, errOut)
	}
	return resp
}

func waitForFile(t *testing.T, path string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil {
			return
		}
	}
	t.Fatalf("%s did not appear", path)
}

func TestCLIKilledOpenIsRecoveredByRetry(t *testing.T) {
	kottos, projectDir, profilePath := buildRecoveryProject(t)
	stateDir := t.TempDir()

	// Another environment that the recovery must leave alone.
	hello := filepath.Join("..", "..", "examples", "hello-app", "kottos.profile.json")
	other := runJSON(t, "open", hello, "--state-dir", stateDir, "--request-id", "req-other", "--max-slots", "2").Session
	t.Cleanup(func() { runCLI("close", other.ID, "--state-dir", stateDir) })

	open := []string{"open", profilePath, "--state-dir", stateDir, "--request-id", "req-killed", "--max-slots", "2"}
	client := exec.Command(kottos, open...)
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	waitForFile(t, filepath.Join(projectDir, "started"))

	var partial session.Session
	for _, s := range *runJSON(t, "status", "--state-dir", stateDir).Sessions {
		if s.RequestID == "req-killed" {
			partial = s
		}
	}
	if partial.State != session.StateStarting {
		t.Fatalf("expected a starting session, got %+v", partial)
	}
	tag := "KOTTOS_SESSION_ID=" + partial.ID
	_ = client.Process.Kill()
	_ = client.Wait()
	if len(processesWithEnv(t, tag)) == 0 {
		t.Fatal("expected the environment to outlive its killed client")
	}

	retried := runJSON(t, open...)
	t.Cleanup(func() { runCLI("close", retried.Session.ID, "--state-dir", stateDir) })
	if retried.Reused || retried.Session.ID == partial.ID || retried.Session.Slot != partial.Slot {
		t.Fatalf("expected a new session in slot %d, got %+v", partial.Slot, retried)
	}
	if pids := processesWithEnv(t, tag); len(pids) > 0 {
		t.Fatalf("processes %v of the killed start survived", pids)
	}
	if _, err := os.Stat(partial.VolumeDir); !os.IsNotExist(err) {
		t.Fatalf("the volume of the killed start survived: %v", err)
	}
	if again := runJSON(t, open...); !again.Reused || again.Session.ID != retried.Session.ID {
		t.Fatalf("expected the same session, got %+v", again)
	}
	if n := len(*runJSON(t, "status", "--state-dir", stateDir, "--all").Sessions); n != 2 {
		t.Fatalf("expected 2 sessions, got %d", n)
	}

	for _, already := range []bool{false, true} {
		if got := runJSON(t, "close", retried.Session.ID, "--state-dir", stateDir); got.AlreadyClosed != already {
			t.Fatalf("expected already_closed=%v, got %+v", already, got)
		}
	}
	if got := runJSON(t, "status", other.ID, "--state-dir", stateDir).Session; got.State != session.StateRunning {
		t.Fatalf("the other session is %s", got.State)
	}
	resp, err := http.Get(other.Endpoint + "/healthz")
	if err != nil {
		t.Fatalf("the other endpoint: %v", err)
	}
	_ = resp.Body.Close()
	if _, err := os.Stat(other.VolumeDir); err != nil {
		t.Fatalf("the other volume: %v", err)
	}
}

func TestCLIParallelRetriesShareOneSession(t *testing.T) {
	kottos, projectDir, profilePath := buildRecoveryProject(t)
	if err := os.WriteFile(filepath.Join(projectDir, "started"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	stateDir := t.TempDir()

	outputs := make([][]byte, 4)
	var wg sync.WaitGroup
	for i := range outputs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			outputs[i], _ = exec.Command(kottos, "open", profilePath, "--state-dir", stateDir, "--request-id", "req-same", "--json").Output()
		}()
	}
	wg.Wait()

	sessions := *runJSON(t, "status", "--state-dir", stateDir, "--all").Sessions
	for _, s := range sessions {
		t.Cleanup(func() { runCLI("close", s.ID, "--state-dir", stateDir) })
	}
	if len(sessions) != 1 {
		t.Fatalf("expected one session, got %+v", sessions)
	}
	started := 0
	for _, out := range outputs {
		var resp jsonEnvelope
		if err := json.Unmarshal(out, &resp); err != nil || !resp.OK || resp.Session.ID != sessions[0].ID {
			t.Fatalf("unexpected result: %s", out)
		}
		if !resp.Reused {
			started++
		}
	}
	if started != 1 {
		t.Fatalf("expected one call to start the environment, got %d", started)
	}
}
