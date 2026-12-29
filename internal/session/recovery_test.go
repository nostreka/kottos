package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/nostreka/kottos/internal/profile"
)

// abandonStart records a start of p that a restart of the machine interrupted
// after its slot, volume and log were allocated.
func abandonStart(t *testing.T, mgr *Manager, p *profile.Profile, requestID string) Session {
	t.Helper()
	id, err := NewID("ses", 6)
	if err != nil {
		t.Fatal(err)
	}
	ticks, _, _ := readProcStat(os.Getpid())
	now := time.Now().UTC()
	res, err := mgr.store.reserveSlot(context.Background(), Session{
		ID:          id,
		State:       StateStarting,
		ProfileName: p.Name,
		ProfilePath: p.SourcePath,
		RequestID:   requestID,
		VolumeDir:   mgr.volumePath(id),
		LogPath:     mgr.logPath(id),
		// The same process number and start time, but from an earlier boot.
		PID:               os.Getpid(),
		ProcessStartTicks: ticks,
		BootID:            "earlier-boot",
		CreatedAt:         now,
		UpdatedAt:         now,
	}, 1)
	if err != nil {
		t.Fatalf("reserveSlot: %v", err)
	}
	if err := os.Mkdir(res.Session.VolumeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(res.Session.LogPath, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	return res.Session
}

func assertGone(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected %s to be gone, got %v", path, err)
		}
	}
}

func TestRetryAfterRestartReplacesPartialStart(t *testing.T) {
	p := newProject(t, "")
	partial := abandonStart(t, p.mgr, p.profile, "req-restart")

	// A volume that no record here owns is not Kottos's to delete.
	foreign := filepath.Join(p.mgr.StateDir, "volumes", "foreign")
	if err := os.Mkdir(foreign, 0o700); err != nil {
		t.Fatal(err)
	}

	opts := OpenOptions{Profile: p.profile, RequestID: "req-restart", MaxSlots: 1}
	res, err := p.mgr.Open(context.Background(), opts)
	if err != nil {
		t.Fatalf("Open after restart: %v", err)
	}
	t.Cleanup(func() { _, _ = p.mgr.Close(res.Session.ID, "") })
	if res.Reused || res.Session.ID == partial.ID || res.Session.Slot != 1 {
		t.Fatalf("expected a new session in the freed slot, got %+v", res)
	}
	assertGone(t, partial.VolumeDir, partial.LogPath)

	again, err := p.mgr.Open(context.Background(), opts)
	if err != nil || !again.Reused || again.Session.ID != res.Session.ID {
		t.Fatalf("expected the retry to return %s, got %+v, %v", res.Session.ID, again, err)
	}
	if all, err := p.mgr.List(true); err != nil || len(all) != 1 {
		t.Fatalf("expected one session, got %+v, %v", all, err)
	}

	for i, wantAlready := range []bool{false, true} {
		closed, err := p.mgr.Close(res.Session.ID, "")
		if err != nil || closed.AlreadyClosed != wantAlready || closed.Session.State != StateClosed {
			t.Fatalf("Close #%d: got %+v, %v", i+1, closed, err)
		}
	}
	assertGone(t, res.Session.VolumeDir)
	assertNoSessionProcess(t, res.Session.ID)
	if _, err := os.Stat(foreign); err != nil {
		t.Fatalf("the foreign volume was touched: %v", err)
	}
}

func TestClosePartialStartTwice(t *testing.T) {
	p := newProject(t, "")
	partial := abandonStart(t, p.mgr, p.profile, "req-partial")
	for i, wantAlready := range []bool{false, true} {
		closed, err := p.mgr.Close(partial.ID, "")
		if err != nil || closed.AlreadyClosed != wantAlready || closed.Session.State != StateClosed {
			t.Fatalf("Close #%d: got %+v, %v", i+1, closed, err)
		}
	}
	assertGone(t, partial.VolumeDir, partial.LogPath)

	// The request never got an environment, so closing the partial start does
	// not use it up. Once it has got one, it does.
	opts := OpenOptions{Profile: p.profile, RequestID: "req-partial", MaxSlots: 1}
	res, err := p.mgr.Open(context.Background(), opts)
	if err != nil || res.Reused || res.Session.ID == partial.ID {
		t.Fatalf("expected a new session, got %+v, %v", res, err)
	}
	if _, err := p.mgr.Close(res.Session.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := p.mgr.Open(context.Background(), opts); !errors.Is(err, ErrRequestIDConflict) {
		t.Fatalf("expected ErrRequestIDConflict, got %v", err)
	}
	if closed, err := p.mgr.Close(partial.ID, ""); err != nil || !closed.AlreadyClosed {
		t.Fatalf("expected the partial start to stay closed, got %+v, %v", closed, err)
	}
}

// An opener exits right after a successful start. A command that read the
// record just before must not take the running environment for an abandoned one.
func TestFinishedOpenIsNotTakenForAbandoned(t *testing.T) {
	p := newProject(t, "")
	sess := p.run(t, nil)

	stale := *sess
	stale.State = StateStarting
	stale.PID, stale.PGID, stale.ProcessStartTicks = os.Getpid(), 0, 1
	got, err := p.mgr.reconcile(stale)
	if err != nil || got.State != StateRunning {
		t.Fatalf("expected the running session, got %+v, %v", got, err)
	}
	if !isSessionGroupOwned(*sess) {
		t.Fatal("the running environment was stopped")
	}
}

// A slow status that read a running session must not reopen a closed record.
func TestStaleReconcileKeepsClosedState(t *testing.T) {
	p := newProject(t, "")
	sess := p.run(t, nil)
	if _, err := p.mgr.Close(sess.ID, ""); err != nil {
		t.Fatal(err)
	}
	if got, err := p.mgr.reconcile(*sess); err != nil || got.State != StateClosed {
		t.Fatalf("expected closed, got %+v, %v", got, err)
	}
}

func TestConcurrentCloseEndsSessionOnce(t *testing.T) {
	p := newProject(t, "")
	sess := p.run(t, nil)

	var wg sync.WaitGroup
	results := make([]*CloseResult, 4)
	errs := make([]error, len(results))
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = p.mgr.Close(sess.ID, "")
		}()
	}
	wg.Wait()

	first := 0
	for i := range results {
		if errs[i] != nil || results[i].Session.State != StateClosed {
			t.Fatalf("Close: got %+v, %v", results[i], errs[i])
		}
		if !results[i].AlreadyClosed {
			first++
		}
	}
	if first != 1 {
		t.Fatalf("expected exactly one call to close the session, got %d", first)
	}
	assertNoSessionProcess(t, sess.ID)
}

func TestTimedOutOpenCanBeRetried(t *testing.T) {
	p := newProject(t, "")
	p.profile.Healthcheck = &profile.Healthcheck{Path: "/", TimeoutSeconds: 1}
	opts := OpenOptions{Profile: p.profile, RequestID: "req-timeout", MaxSlots: 1}
	if _, err := p.mgr.Open(context.Background(), opts); !errors.Is(err, ErrStartFailed) {
		t.Fatalf("expected ErrStartFailed, got %v", err)
	}
	if all, err := p.mgr.List(true); err != nil || len(all) != 0 {
		t.Fatalf("the timed out start left %+v, %v", all, err)
	}

	p.profile.Healthcheck = nil
	res, err := p.mgr.Open(context.Background(), opts)
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if _, err := p.mgr.Close(res.Session.ID, ""); err != nil {
		t.Fatal(err)
	}
}

func TestCloseRemovesVolumeWithReadOnlyDirectories(t *testing.T) {
	p := newProject(t, `cd "$KOTTOS_VOLUME" && mkdir -p cache/module && echo x > cache/module/file && chmod 555 cache/module cache; cd "$OLDPWD"`)
	p.profile.Permissions.Tools = append(p.profile.Permissions.Tools, "mkdir", "chmod")
	sess := p.run(t, nil)
	if info, err := os.Stat(filepath.Join(sess.VolumeDir, "cache", "module")); err != nil || info.Mode().Perm() != 0o555 {
		t.Fatalf("expected a read-only directory, got %v, %v", info, err)
	}
	if _, err := p.mgr.Close(sess.ID, ""); err != nil {
		t.Fatal(err)
	}
	assertGone(t, sess.VolumeDir)
}

func TestAbandonedStartSparesProcessThatOnlyCarriesTheVariable(t *testing.T) {
	for name, bootID := range map[string]string{"after a restart": "earlier-boot", "same boot": readBootID()} {
		for _, detached := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, detached=%v", name, detached), func(t *testing.T) {
				p := newProject(t, "")
				partial := abandonStart(t, p.mgr, p.profile, "req-foreign")
				partial.BootID, partial.ProcessStartTicks = bootID, 1
				if saved, err := p.mgr.store.saveSession(partial, StateStarting); err != nil || !saved {
					t.Fatalf("saveSession: %v, %v", saved, err)
				}

				foreign := exec.Command("sleep", "30")
				foreign.Env = []string{sessionEnv(partial.ID)}
				foreign.SysProcAttr = &syscall.SysProcAttr{Setsid: detached}
				if err := foreign.Start(); err != nil {
					t.Fatal(err)
				}
				defer func() {
					_ = foreign.Process.Kill()
					_ = foreign.Wait()
				}()
				if _, err := p.mgr.Get(partial.ID); !errors.Is(err, ErrSessionNotFound) {
					t.Fatalf("expected ErrSessionNotFound, got %v", err)
				}
				if _, _, ok := readProcStat(foreign.Process.Pid); !ok {
					t.Fatal("a process outside the environment was stopped")
				}
			})
		}
	}
}
