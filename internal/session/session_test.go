package session

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nostreka/kottos/internal/profile"
	"github.com/nostreka/kottos/internal/sandbox"
)

func TestMain(m *testing.M) {
	sandbox.RunInit()
	os.Exit(m.Run())
}

func buildExampleBinary(t *testing.T) string {
	t.Helper()
	binPath := filepath.Join(t.TempDir(), "hello-app")
	cmd := exec.Command("go", "build", "-o", binPath, ".")
	cmd.Dir = "../../examples/hello-app"
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build hello-app: %v\n%s", err, out)
	}
	return binPath
}

func makeBinaryProfile(binPath, name string) *profile.Profile {
	return &profile.Profile{
		Version:         profile.SupportedVersion,
		Name:            name,
		Command:         []string{binPath},
		PortEnv:         "PORT",
		SourcePath:      filepath.Join(filepath.Dir(binPath), name+".profile.json"),
		ResolvedWorkdir: filepath.Dir(binPath),
		Healthcheck: &profile.Healthcheck{
			Path:           "/healthz",
			TimeoutSeconds: 10,
		},
	}
}

func TestOpenStatusCloseAndIsolation(t *testing.T) {
	binPath := buildExampleBinary(t)
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	p := makeBinaryProfile(binPath, "hello-app")

	// Open two independent sessions.
	res1, err := mgr.Open(context.Background(), OpenOptions{
		Profile:   p,
		RequestID: "req-open-1",
	})
	if err != nil {
		t.Fatalf("Open(1): %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.Close(res1.Session.ID, "req-cleanup-1") })

	res2, err := mgr.Open(context.Background(), OpenOptions{
		Profile:   p,
		RequestID: "req-open-2",
	})
	if err != nil {
		t.Fatalf("Open(2): %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.Close(res2.Session.ID, "req-cleanup-2") })

	if res1.Session.ID == res2.Session.ID || res1.Session.Port == res2.Session.Port {
		t.Fatalf("expected distinct sessions and ports: s1=%+v s2=%+v", res1.Session, res2.Session)
	}

	// Idempotent open with the same request_id reuses the running session.
	reused, err := mgr.Open(context.Background(), OpenOptions{
		Profile:   p,
		RequestID: "req-open-1",
	})
	if err != nil {
		t.Fatalf("Open(reuse): %v", err)
	}
	if !reused.Reused || reused.Session.ID != res1.Session.ID {
		t.Fatalf("expected reused session %s, got %+v", res1.Session.ID, reused)
	}

	// Verify HTTP endpoint responds.
	resp, err := http.Get(res1.Session.Endpoint + "/")
	if err != nil {
		t.Fatalf("GET %s: %v", res1.Session.Endpoint, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d", resp.StatusCode)
	}

	// Status lists both running sessions.
	active, err := mgr.List(false)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(active) != 2 {
		t.Fatalf("expected 2 active sessions, got %d", len(active))
	}

	// Closing session 1 leaves session 2 intact.
	closed1, err := mgr.Close(res1.Session.ID, "req-close-1")
	if err != nil {
		t.Fatalf("Close(1): %v", err)
	}
	if closed1.AlreadyClosed || closed1.Session.State != StateClosed {
		t.Fatalf("unexpected close result: %+v", closed1)
	}
	if isProcessGroupAlive(res1.Session.PGID) {
		t.Fatalf("expected session 1 process group %d to be stopped", res1.Session.PGID)
	}

	// Idempotent close succeeds cleanly.
	closedAgain, err := mgr.Close(res1.Session.ID, "req-close-1b")
	if err != nil {
		t.Fatalf("Close(1 again): %v", err)
	}
	if !closedAgain.AlreadyClosed {
		t.Fatalf("expected AlreadyClosed=true")
	}

	// Reusing a closed session's request_id returns a conflict error.
	if _, err := mgr.Open(context.Background(), OpenOptions{
		Profile:   p,
		RequestID: "req-open-1",
	}); !errors.Is(err, ErrRequestIDConflict) {
		t.Fatalf("expected ErrRequestIDConflict, got %v", err)
	}

	// Session 2 is still running and reachable.
	s2, err := mgr.Get(res2.Session.ID)
	if err != nil {
		t.Fatalf("Get(2): %v", err)
	}
	if s2.State != StateRunning {
		t.Fatalf("expected session 2 to remain running, got %s", s2.State)
	}
	resp2, err := http.Get(res2.Session.Endpoint + "/healthz")
	if err != nil {
		t.Fatalf("GET session 2 healthz: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected session 2 HTTP 200, got %d", resp2.StatusCode)
	}
}

func TestOpenFailureCleansUp(t *testing.T) {
	stateDir, projectDir := t.TempDir(), t.TempDir()
	mgr, err := NewManager(stateDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	p := &profile.Profile{
		Version:         profile.SupportedVersion,
		Name:            "failing-app",
		Command:         []string{"sh", "-c", "echo boom >&2; exit 42"},
		SourcePath:      filepath.Join(projectDir, "failing.profile.json"),
		ResolvedWorkdir: projectDir,
		Healthcheck: &profile.Healthcheck{
			Path:           "/healthz",
			TimeoutSeconds: 5,
		},
	}

	_, err = mgr.Open(context.Background(), OpenOptions{Profile: p, RequestID: "req-fail"})
	if !errors.Is(err, ErrStartFailed) {
		t.Fatalf("expected ErrStartFailed, got %v", err)
	}
	if !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected log tail in error, got %v", err)
	}

	entries, err := os.ReadDir(filepath.Join(stateDir, "sessions"))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected zero leftover files after failed open, got %d", len(entries))
	}
}

func TestOpenCancellationCleansUp(t *testing.T) {
	stateDir, projectDir := t.TempDir(), t.TempDir()
	mgr, err := NewManager(stateDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	p := &profile.Profile{
		Version:         profile.SupportedVersion,
		Name:            "slow-app",
		Command:         []string{"sleep", "30"},
		SourcePath:      filepath.Join(projectDir, "slow.profile.json"),
		ResolvedWorkdir: projectDir,
		Healthcheck: &profile.Healthcheck{
			Path:           "/healthz",
			TimeoutSeconds: 30,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer cancel()

	_, err = mgr.Open(ctx, OpenOptions{Profile: p, RequestID: "req-cancel"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}

	entries, err := os.ReadDir(filepath.Join(stateDir, "sessions"))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected zero leftover files after canceled open, got %d", len(entries))
	}
}

func TestStatusReconcilesExternallyStoppedProcess(t *testing.T) {
	binPath := buildExampleBinary(t)
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	res, err := mgr.Open(context.Background(), OpenOptions{
		Profile:   makeBinaryProfile(binPath, "hello-app"),
		RequestID: "req-ext-stop",
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.Close(res.Session.ID, "req-cleanup") })

	_ = syscall.Kill(-res.Session.PGID, syscall.SIGKILL)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && isProcessGroupAlive(res.Session.PGID) {
		time.Sleep(25 * time.Millisecond)
	}

	got, err := mgr.Get(res.Session.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != StateStopped {
		t.Fatalf("expected reconciled state %q, got %q", StateStopped, got.State)
	}
}

func TestCloseAndReconcileDoNotSignalUnrelatedProcessGroup(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Start an unrelated process in its own process group.
	unrelated := exec.Command("sleep", "30")
	unrelated.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := unrelated.Start(); err != nil {
		t.Fatalf("start unrelated process: %v", err)
	}
	unrelatedDone := make(chan error, 1)
	go func() { unrelatedDone <- unrelated.Wait() }()
	t.Cleanup(func() {
		terminateProcessGroup(unrelated.Process.Pid, 1*time.Second)
		select {
		case <-unrelatedDone:
		case <-time.After(1 * time.Second):
		}
	})

	unrelatedPID := unrelated.Process.Pid
	now := time.Now().UTC()

	// Case 1: Session record still claims "running" but points at a reused PID/PGID.
	reusedRunning := Session{
		ID:                "ses_reused_run",
		State:             StateRunning,
		ProfileName:       "hello-app",
		ProfileVersion:    profile.SupportedVersion,
		ProfilePath:       "/tmp/fake.profile.json",
		RequestID:         "req-reused-run",
		PID:               unrelatedPID,
		PGID:              unrelatedPID,
		BootID:            readBootID(),
		ProcessStartTicks: 1, // does not match unrelated process
		LogPath:           filepath.Join(mgr.StateDir, "sessions", "ses_reused_run.log"),
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if _, err := mgr.store.reserveSlot(context.Background(), reusedRunning, DefaultMaxSlots); err != nil {
		t.Fatalf("reserveSlot(running): %v", err)
	}

	got, err := mgr.Get(reusedRunning.ID)
	if err != nil {
		t.Fatalf("Get(reusedRunning): %v", err)
	}
	if got.State != StateStopped {
		t.Fatalf("expected reconciled state %q for reused PID/PGID, got %q", StateStopped, got.State)
	}

	res, err := mgr.Close(reusedRunning.ID, "req-close-reused-run")
	if err != nil {
		t.Fatalf("Close(reusedRunning): %v", err)
	}
	if res.Session.State != StateClosed {
		t.Fatalf("expected closed state, got %q", res.Session.State)
	}

	// Case 2: Session record already marked "stopped" pointing at the unrelated process group.
	reusedStopped := Session{
		ID:             "ses_reused_stop",
		State:          StateStopped,
		ProfileName:    "hello-app",
		ProfileVersion: profile.SupportedVersion,
		ProfilePath:    "/tmp/fake.profile.json",
		RequestID:      "req-reused-stop",
		PID:            unrelatedPID,
		PGID:           unrelatedPID,
		LogPath:        filepath.Join(mgr.StateDir, "sessions", "ses_reused_stop.log"),
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if _, err := mgr.store.reserveSlot(context.Background(), reusedStopped, DefaultMaxSlots); err != nil {
		t.Fatalf("reserveSlot(stopped): %v", err)
	}
	if _, err := mgr.Close(reusedStopped.ID, "req-close-reused-stop"); err != nil {
		t.Fatalf("Close(reusedStopped): %v", err)
	}

	// The unrelated process group must still be alive.
	if !isProcessGroupAlive(unrelatedPID) {
		t.Fatalf("unrelated process group %d was killed by Close", unrelatedPID)
	}
}

func TestCloseTerminatesSurvivingChildAfterLeaderExits(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	p := &profile.Profile{
		Version:         profile.SupportedVersion,
		Name:            "leader-exits",
		Command:         []string{"sh", "-c", "sleep 30 >/dev/null 2>&1 & sleep 0.3"},
		Permissions:     profile.Permissions{Tools: []string{"sleep"}},
		SourcePath:      filepath.Join(dir, "leader-exits.profile.json"),
		ResolvedWorkdir: dir,
	}

	res, err := mgr.Open(context.Background(), OpenOptions{
		Profile:   p,
		RequestID: "req-leader-exits",
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.Close(res.Session.ID, "req-cleanup") })

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, ok := readProcStat(res.Session.PID); !ok {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Leader exited, but child still runs in the session's process group with KOTTOS_SESSION_ID.
	got, err := mgr.Get(res.Session.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != StateRunning {
		t.Fatalf("expected session to remain running while child runs, got %q", got.State)
	}

	if _, err := mgr.Close(res.Session.ID, "req-close-leader-exits"); err != nil {
		t.Fatalf("Close: %v", err)
	}

	assertNoSessionProcess(t, res.Session.ID)
}

// assertNoSessionProcess fails when any process of the session is still alive.
func assertNoSessionProcess(t *testing.T, sessionID string) {
	t.Helper()
	var alive []string
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
		alive = nil
		entries, err := os.ReadDir("/proc")
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if pid, err := strconv.Atoi(entry.Name()); err == nil && procHasEnv(pid, sessionEnv(sessionID)) {
				alive = append(alive, entry.Name())
			}
		}
		if len(alive) == 0 {
			return
		}
	}
	t.Fatalf("processes of session %s are still alive: %v", sessionID, alive)
}
