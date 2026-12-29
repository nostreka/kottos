package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nostreka/kottos/internal/profile"
	"github.com/nostreka/kottos/internal/sandbox"
)

func TestThreeParallelOpensWithTwoSlots(t *testing.T) {
	binPath := buildExampleBinary(t)
	stateDir := t.TempDir()
	mgr, err := NewManager(stateDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.CloseStore() })

	p := makeBinaryProfile(binPath, "hello-app")
	policy := &sandbox.Policy{
		Version:  sandbox.PolicyVersion,
		MaxSlots: 2,
	}

	type outcome struct {
		res *OpenResult
		err error
	}
	start := make(chan struct{})
	outcomes := make([]outcome, 3)
	var wg sync.WaitGroup
	for i := range 3 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			res, err := mgr.Open(context.Background(), OpenOptions{
				Profile:   p,
				Policy:    policy,
				RequestID: fmt.Sprintf("req-parallel-%d", idx),
				Owner:     fmt.Sprintf("agent-%d", idx),
				TTL:       2 * time.Minute,
			})
			outcomes[idx] = outcome{res: res, err: err}
		}(i)
	}
	close(start)
	wg.Wait()

	var opened []Session
	var busyCount int
	for i, o := range outcomes {
		if o.err == nil {
			opened = append(opened, o.res.Session)
			sessID := o.res.Session.ID
			t.Cleanup(func() { _, _ = mgr.Close(sessID, "req-cleanup-"+sessID) })
			continue
		}
		if errors.Is(o.err, ErrBusy) {
			busyCount++
			continue
		}
		t.Fatalf("request %d failed with unexpected error: %v", i, o.err)
	}

	if len(opened) != 2 || busyCount != 1 {
		t.Fatalf("expected 2 opened and 1 busy, got %d opened and %d busy", len(opened), busyCount)
	}

	s1, s2 := opened[0], opened[1]
	if s1.ID == s2.ID {
		t.Fatalf("expected distinct session IDs, got %s", s1.ID)
	}
	if s1.Slot == s2.Slot || s1.Slot < 1 || s1.Slot > 2 || s2.Slot < 1 || s2.Slot > 2 {
		t.Fatalf("expected distinct slots in [1,2], got %d and %d", s1.Slot, s2.Slot)
	}
	if s1.Port == s2.Port || s1.Endpoint == s2.Endpoint {
		t.Fatalf("expected distinct endpoints, got %s and %s", s1.Endpoint, s2.Endpoint)
	}
	if s1.VolumeDir == "" || s2.VolumeDir == "" || s1.VolumeDir == s2.VolumeDir {
		t.Fatalf("expected distinct non-empty volume dirs, got %q and %q", s1.VolumeDir, s2.VolumeDir)
	}
	if s1.Network != profile.NetworkLoopback || s2.Network != profile.NetworkLoopback {
		t.Fatalf("expected loopback network, got %q and %q", s1.Network, s2.Network)
	}
	if s1.Owner == "" || s2.Owner == "" || s1.Owner == s2.Owner {
		t.Fatalf("expected distinct owners, got %q and %q", s1.Owner, s2.Owner)
	}
	if s1.ExpiresAt == nil || s2.ExpiresAt == nil || s1.TTLSeconds != 120 || s2.TTLSeconds != 120 {
		t.Fatalf("expected TTL metadata on both sessions, got s1=(%d,%v) s2=(%d,%v)", s1.TTLSeconds, s1.ExpiresAt, s2.TTLSeconds, s2.ExpiresAt)
	}

	// Verify both endpoints respond independently with their own session_id, slot, and volume.
	for _, s := range []Session{s1, s2} {
		resp, err := http.Get(s.Endpoint + "/")
		if err != nil {
			t.Fatalf("GET %s: %v", s.Endpoint, err)
		}
		var body map[string]string
		err = json.NewDecoder(resp.Body).Decode(&body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("decode %s: %v", s.Endpoint, err)
		}
		if body["session_id"] != s.ID || body["volume"] != s.VolumeDir || body["owner"] != s.Owner {
			t.Fatalf("unexpected response from %s: got %+v, want id=%s volume=%s owner=%s", s.Endpoint, body, s.ID, s.VolumeDir, s.Owner)
		}
	}

	// Close the first session and confirm its volume is removed and its slot is reused.
	freedSlot := s1.Slot
	freedVolume := s1.VolumeDir
	if _, err := mgr.Close(s1.ID, "req-close-first"); err != nil {
		t.Fatalf("Close(%s): %v", s1.ID, err)
	}
	if _, err := os.Stat(freedVolume); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected closed session volume %s to be removed, stat err=%v", freedVolume, err)
	}

	reused, err := mgr.Open(context.Background(), OpenOptions{
		Profile:   p,
		Policy:    policy,
		RequestID: "req-after-close",
		Owner:     "agent-reused",
	})
	if err != nil {
		t.Fatalf("Open after close: %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.Close(reused.Session.ID, "req-cleanup-reused") })

	if reused.Session.Slot != freedSlot {
		t.Fatalf("expected new session to reuse freed slot %d, got %d", freedSlot, reused.Session.Slot)
	}
	if reused.Session.VolumeDir == freedVolume || reused.Session.VolumeDir == s2.VolumeDir {
		t.Fatalf("expected fresh volume dir, got %s", reused.Session.VolumeDir)
	}
	if reused.Session.Endpoint == s2.Endpoint {
		t.Fatalf("expected distinct endpoint from surviving session %s", s2.Endpoint)
	}
}

func TestVolumeIsolationBetweenParallelSessions(t *testing.T) {
	stateDir, projectDir := t.TempDir(), t.TempDir()
	mgr, err := NewManager(stateDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.CloseStore() })

	p := &profile.Profile{
		Version:         profile.SupportedVersion,
		Name:            "vol-writer",
		Command:         []string{"sh", "-c", `printf '%s' "$KOTTOS_SESSION_ID" > "$KOTTOS_VOLUME/marker.txt"; exec sleep 30`},
		Permissions:     profile.Permissions{Tools: []string{"sleep"}},
		SourcePath:      filepath.Join(projectDir, "kottos.profile.json"),
		ResolvedWorkdir: projectDir,
	}

	r1, err := mgr.Open(context.Background(), OpenOptions{Profile: p, RequestID: "req-vol-1", MaxSlots: 2})
	if err != nil {
		t.Fatalf("Open(1): %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.Close(r1.Session.ID, "req-vol-close-1") })

	r2, err := mgr.Open(context.Background(), OpenOptions{Profile: p, RequestID: "req-vol-2", MaxSlots: 2})
	if err != nil {
		t.Fatalf("Open(2): %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.Close(r2.Session.ID, "req-vol-close-2") })

	// Each session wrote its own session ID into its own isolated volume.
	for _, s := range []Session{r1.Session, r2.Session} {
		data, err := os.ReadFile(filepath.Join(s.VolumeDir, "marker.txt"))
		if err != nil {
			t.Fatalf("read marker from %s: %v", s.VolumeDir, err)
		}
		if string(data) != s.ID {
			t.Fatalf("marker mismatch in %s: got %q, want %q", s.VolumeDir, string(data), s.ID)
		}
	}

	// A third session attempting to read r1's volume or kottos.db must fail.
	probe := &profile.Profile{
		Version: profile.SupportedVersion,
		Name:    "vol-probe",
		Command: []string{
			"sh", "-c",
			fmt.Sprintf(
				`if [ -e %q ] || [ -e %q ]; then echo LEAKED > "$KOTTOS_VOLUME/result.txt"; else echo ISOLATED > "$KOTTOS_VOLUME/result.txt"; fi; exec sleep 30`,
				filepath.Join(r1.Session.VolumeDir, "marker.txt"),
				filepath.Join(stateDir, "kottos.db"),
			),
		},
		Permissions:     profile.Permissions{Tools: []string{"sleep"}},
		SourcePath:      filepath.Join(projectDir, "probe.profile.json"),
		ResolvedWorkdir: projectDir,
	}
	r3, err := mgr.Open(context.Background(), OpenOptions{Profile: probe, RequestID: "req-vol-probe", MaxSlots: 3})
	if err != nil {
		t.Fatalf("Open(probe): %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.Close(r3.Session.ID, "req-vol-close-3") })

	result, err := os.ReadFile(filepath.Join(r3.Session.VolumeDir, "result.txt"))
	if err != nil {
		t.Fatalf("read probe result: %v", err)
	}
	if string(result) != "ISOLATED\n" {
		t.Fatalf("expected ISOLATED, got %q", string(result))
	}
}

func TestTTLExpirationFreesSlotAndCleansVolume(t *testing.T) {
	stateDir, projectDir := t.TempDir(), t.TempDir()
	mgr, err := NewManager(stateDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.CloseStore() })

	p := &profile.Profile{
		Version:         profile.SupportedVersion,
		Name:            "short-ttl",
		Command:         []string{"sleep", "30"},
		SourcePath:      filepath.Join(projectDir, "kottos.profile.json"),
		ResolvedWorkdir: projectDir,
	}

	r1, err := mgr.Open(context.Background(), OpenOptions{
		Profile:   p,
		RequestID: "req-ttl-1",
		MaxSlots:  1,
		TTL:       1200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Open(1): %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.Close(r1.Session.ID, "req-ttl-cleanup-1") })

	// While alive, slot 1 is busy.
	if _, err := mgr.Open(context.Background(), OpenOptions{
		Profile:   p,
		RequestID: "req-ttl-busy",
		MaxSlots:  1,
	}); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected ErrBusy while slot 1 is held, got %v", err)
	}

	// Wait for TTL to elapse; sandbox-init should terminate the process and reconcile frees the slot.
	time.Sleep(1600 * time.Millisecond)

	got, err := mgr.Get(r1.Session.ID)
	if err != nil {
		t.Fatalf("Get expired session: %v", err)
	}
	if got.State != StateExpired {
		t.Fatalf("expected state %q after TTL expiry, got %q", StateExpired, got.State)
	}
	if got.Slot != 0 {
		t.Fatalf("expected expired session slot to be cleared, got %d", got.Slot)
	}
	assertNoSessionProcess(t, r1.Session.ID)
	if _, err := os.Stat(r1.Session.VolumeDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected expired volume %s to be removed, stat err=%v", r1.Session.VolumeDir, err)
	}

	// Slot 1 must now be reusable.
	r2, err := mgr.Open(context.Background(), OpenOptions{
		Profile:   p,
		RequestID: "req-ttl-2",
		MaxSlots:  1,
	})
	if err != nil {
		t.Fatalf("Open after TTL expiry: %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.Close(r2.Session.ID, "req-ttl-cleanup-2") })

	if r2.Session.Slot != 1 {
		t.Fatalf("expected reused slot 1, got %d", r2.Session.Slot)
	}
}

func TestFailedAndCanceledOpenReleaseSlotAndCleanVolume(t *testing.T) {
	stateDir, projectDir := t.TempDir(), t.TempDir()
	mgr, err := NewManager(stateDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.CloseStore() })

	failing := &profile.Profile{
		Version:         profile.SupportedVersion,
		Name:            "fail-slot",
		Command:         []string{"sh", "-c", "exit 1"},
		SourcePath:      filepath.Join(projectDir, "fail.profile.json"),
		ResolvedWorkdir: projectDir,
		Healthcheck:     &profile.Healthcheck{Path: "/healthz", TimeoutSeconds: 5},
	}
	if _, err := mgr.Open(context.Background(), OpenOptions{Profile: failing, RequestID: "req-fail-slot", MaxSlots: 1}); !errors.Is(err, ErrStartFailed) {
		t.Fatalf("expected ErrStartFailed, got %v", err)
	}

	slow := &profile.Profile{
		Version:         profile.SupportedVersion,
		Name:            "cancel-slot",
		Command:         []string{"sleep", "30"},
		SourcePath:      filepath.Join(projectDir, "slow.profile.json"),
		ResolvedWorkdir: projectDir,
		Healthcheck:     &profile.Healthcheck{Path: "/healthz", TimeoutSeconds: 30},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := mgr.Open(ctx, OpenOptions{Profile: slow, RequestID: "req-cancel-slot", MaxSlots: 1}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}

	if entries, err := os.ReadDir(filepath.Join(stateDir, "volumes")); err != nil || len(entries) != 0 {
		t.Fatalf("expected zero leftover volumes after failure/cancel, got len=%d err=%v", len(entries), err)
	}

	// Slot 1 must be free after both failures.
	okProfile := &profile.Profile{
		Version:         profile.SupportedVersion,
		Name:            "ok-slot",
		Command:         []string{"sleep", "30"},
		SourcePath:      filepath.Join(projectDir, "ok.profile.json"),
		ResolvedWorkdir: projectDir,
	}
	res, err := mgr.Open(context.Background(), OpenOptions{Profile: okProfile, RequestID: "req-ok-slot", MaxSlots: 1})
	if err != nil {
		t.Fatalf("Open after failed/canceled opens: %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.Close(res.Session.ID, "req-cleanup-ok") })
	if res.Session.Slot != 1 {
		t.Fatalf("expected slot 1, got %d", res.Session.Slot)
	}
}

func TestPolicySlotAndTTLLimits(t *testing.T) {
	stateDir, projectDir := t.TempDir(), t.TempDir()
	mgr, err := NewManager(stateDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.CloseStore() })

	p := &profile.Profile{
		Version:         profile.SupportedVersion,
		Name:            "limited",
		Command:         []string{"sleep", "30"},
		SourcePath:      filepath.Join(projectDir, "kottos.profile.json"),
		ResolvedWorkdir: projectDir,
	}
	policy := &sandbox.Policy{
		Version:           sandbox.PolicyVersion,
		MaxSlots:          2,
		DefaultTTLSeconds: 45,
		MaxTTLSeconds:     60,
	}

	if _, err := mgr.Open(context.Background(), OpenOptions{
		Profile:   p,
		Policy:    policy,
		RequestID: "req-over-slots",
		MaxSlots:  3,
	}); !errors.Is(err, sandbox.ErrDenied) {
		t.Fatalf("expected ErrDenied for max_slots > policy, got %v", err)
	}

	if _, err := mgr.Open(context.Background(), OpenOptions{
		Profile:   p,
		Policy:    policy,
		RequestID: "req-over-ttl",
		TTL:       90 * time.Second,
	}); !errors.Is(err, sandbox.ErrDenied) {
		t.Fatalf("expected ErrDenied for ttl > policy, got %v", err)
	}

	res, err := mgr.Open(context.Background(), OpenOptions{
		Profile:   p,
		Policy:    policy,
		RequestID: "req-policy-default-ttl",
	})
	if err != nil {
		t.Fatalf("Open with policy defaults: %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.Close(res.Session.ID, "req-cleanup-policy") })
	if res.Session.TTLSeconds != 45 {
		t.Fatalf("expected policy default TTL 45s, got %d", res.Session.TTLSeconds)
	}
}
