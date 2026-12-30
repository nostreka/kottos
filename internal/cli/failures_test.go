package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/nostreka/kottos/internal/session"
)

// trial is a synthetic project with a state directory of its own, so that
// killing its processes cannot touch other sessions.
type trial struct {
	t        *testing.T
	kottos   string
	project  string
	stateDir string
}

func newTrial(t *testing.T, command string) *trial {
	t.Helper()
	t.Parallel()
	buildTestBinaries(t)
	tr := &trial{t: t, kottos: filepath.Join(hostTestBinaries.dir, "bin", "kottos"), project: t.TempDir(), stateDir: t.TempDir()}
	binary, err := os.ReadFile(filepath.Join(hostTestBinaries.dir, "echo"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tr.project, "echo"), binary, 0o755); err != nil {
		t.Fatal(err)
	}
	tr.writeProfile(command, `, "healthcheck": {"path": "/", "timeout_seconds": 20}`)
	t.Cleanup(func() {
		for _, s := range *tr.run("status").Sessions {
			tr.run("close", s.ID)
		}
	})
	return tr
}

func (tr *trial) writeProfile(command, healthcheck string) {
	tr.t.Helper()
	data := fmt.Sprintf(`{"version": 1, "name": "trial", "command": ["sh", "-c", %q],
"permissions": {"tools": ["setsid", "sleep"]}%s}`, command, healthcheck)
	if err := os.WriteFile(filepath.Join(tr.project, "kottos.profile.json"), []byte(data), 0o644); err != nil {
		tr.t.Fatal(err)
	}
}

func (tr *trial) command(args ...string) *exec.Cmd {
	return exec.Command(tr.kottos, append(args, "--state-dir", tr.stateDir, "--json")...)
}

func (tr *trial) run(args ...string) jsonEnvelope {
	tr.t.Helper()
	out, _ := tr.command(args...).Output()
	var env jsonEnvelope
	if err := json.Unmarshal(out, &env); err != nil {
		tr.t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return env
}

func (tr *trial) mustRun(args ...string) jsonEnvelope {
	tr.t.Helper()
	env := tr.run(args...)
	if !env.OK {
		tr.t.Fatalf("%v failed: %+v", args, env.Error)
	}
	return env
}

func (tr *trial) wait(what string, limit time.Duration, done func() bool) {
	tr.t.Helper()
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if done() {
			return
		}
	}
	tr.t.Fatalf("timeout waiting for %s", what)
}

// expectEnded waits until the processes are gone. It runs no kottos command,
// because every command cleans up.
func (tr *trial) expectEnded(processes []session.Process, limit time.Duration) {
	tr.t.Helper()
	tr.wait("the processes to end", limit, func() bool {
		return !slices.ContainsFunc(processes, func(p session.Process) bool {
			now := session.IdentifyProcess(p.PID)
			return now.StartTicks != 0 && now == p
		})
	})
}

func (tr *trial) expectNoVolumes() {
	tr.t.Helper()
	if left, _ := os.ReadDir(filepath.Join(tr.stateDir, "volumes")); len(left) > 0 {
		tr.t.Errorf("volumes are left: %v", left)
	}
}

// environmentOf returns the processes of a session: the supervising one, the
// first one inside, the command and its children.
func environmentOf(t *testing.T, supervisor int) []session.Process {
	t.Helper()
	children := map[int][]int{}
	stats, _ := filepath.Glob("/proc/[0-9]*/stat")
	for _, path := range stats {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		fields := strings.Fields(string(data[strings.LastIndexByte(string(data), ')')+1:]))
		pid, _ := strconv.Atoi(filepath.Base(filepath.Dir(path)))
		parent, _ := strconv.Atoi(fields[1])
		children[parent] = append(children[parent], pid)
	}
	pids := []int{supervisor}
	for i := 0; i < len(pids); i++ {
		pids = append(pids, children[pids[i]]...)
	}
	var found []session.Process
	for _, pid := range pids {
		found = append(found, session.IdentifyProcess(pid))
	}
	return found
}

func ask(endpoint string) (map[string]string, error) {
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get(endpoint)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var seen map[string]string
	return seen, json.NewDecoder(resp.Body).Decode(&seen)
}

func TestParallelCopiesKeepTheirData(t *testing.T) {
	tr := newTrial(t, "exec ./echo")
	copies := make([]*session.Session, 4)
	marker := func(i int) string { return fmt.Sprintf("marker-%d", i) }
	args := func(i int) []string {
		return []string{"open", tr.project, "--overlay", filepath.Join(tr.stateDir, "..", "overlays", marker(i)), "--request-id", marker(i)}
	}
	for i := range copies {
		overlay := args(i)[3]
		if err := os.MkdirAll(overlay, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(overlay, "message.txt"), []byte(marker(i)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Each request is sent twice at the same time.
	results := make([][]byte, 2*len(copies))
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() { results[i], _ = tr.command(args(i % len(copies))...).Output() })
	}
	wg.Wait()
	for i, out := range results {
		var env jsonEnvelope
		if err := json.Unmarshal(out, &env); err != nil || !env.OK {
			t.Fatalf("open %d: %v\n%s", i, err, out)
		}
		n := i % len(copies)
		if copies[n] != nil && copies[n].ID != env.Session.ID {
			t.Fatalf("request %d has two sessions", n)
		}
		copies[n] = env.Session
	}
	check := func(i int) {
		t.Helper()
		seen, err := ask(copies[i].Endpoint)
		if err != nil {
			t.Fatalf("copy %d: %v", i, err)
		}
		if seen["overlay"] != marker(i) || seen["stored"] != marker(i) || seen["volumes"] != copies[i].VolumeDir {
			t.Fatalf("copy %d saw foreign data: %v", i, seen)
		}
	}
	for i := range copies {
		check(i)
	}

	environment := environmentOf(t, copies[0].PID)
	_ = syscall.Kill(copies[0].PID, syscall.SIGKILL)
	tr.expectEnded(environment, 5*time.Second)
	tr.mustRun("close", copies[1].ID)
	check(2)
	check(3)

	for i, s := range copies {
		tr.mustRun("close", s.ID)
		out := filepath.Join(t.TempDir(), "bundle")
		tr.mustRun("evidence", "export", s.ID, "--out", out)
		if data, err := os.ReadFile(filepath.Join(out, "artifacts", "message.txt")); err != nil || string(data) != marker(i) {
			t.Errorf("evidence of copy %d: %q, %v", i, data, err)
		}
	}
	tr.expectNoVolumes()
}

// The command leaves a detached process behind, which no signal to the process
// group reaches.
const detaching = "setsid sleep 60 & "

func TestKilledDuringStart(t *testing.T) {
	for name, victims := range map[string]struct{ client, supervisor bool }{
		"client": {client: true}, "supervisor": {supervisor: true}, "both": {client: true, supervisor: true},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newTrial(t, detaching+"if [ ! -e started ]; then echo yes > started; sleep 30; fi; exec ./echo")
			open := []string{"open", tr.project, "--request-id", "req-killed", "--ttl", "60s"}
			client := tr.command(open...)
			if err := client.Start(); err != nil {
				t.Fatal(err)
			}
			waitForFile(t, filepath.Join(tr.project, "started"))
			partial := (*tr.mustRun("status").Sessions)[0]
			environment := environmentOf(t, client.Process.Pid)[1:]
			if victims.client {
				_ = client.Process.Kill()
				_ = client.Wait()
			}
			if victims.supervisor {
				_ = syscall.Kill(environment[0].PID, syscall.SIGKILL)
				tr.expectEnded(environment, 5*time.Second)
			}
			if !victims.client {
				_ = client.Wait()
			}

			retried := tr.mustRun(open...)
			if retried.Reused || retried.Session.ID == partial.ID {
				t.Fatalf("expected a new session, got %+v", retried)
			}
			tr.expectEnded(environment, time.Second)
			if again := tr.mustRun(open...); !again.Reused || again.Session.ID != retried.Session.ID {
				t.Fatalf("expected the same session, got %+v", again)
			}
			if all := *tr.mustRun("status", "--all").Sessions; len(all) != 1 {
				t.Fatalf("expected one session, got %+v", all)
			}
			tr.mustRun("close", retried.Session.ID)
			tr.expectNoVolumes()
		})
	}
}

func TestKilledWhileRunning(t *testing.T) {
	for i, name := range []string{"supervisor", "first process"} {
		t.Run(name, func(t *testing.T) {
			tr := newTrial(t, detaching+"exec ./echo")
			open := []string{"open", tr.project, "--request-id", "req-running", "--ttl", "60s"}
			s := tr.mustRun(open...).Session
			environment := environmentOf(t, s.PID)
			_ = syscall.Kill(environment[i].PID, syscall.SIGKILL)
			tr.expectEnded(environment, 5*time.Second)

			if got := tr.mustRun("status", s.ID).Session; got.State != session.StateStopped {
				t.Fatalf("expected a stopped session, got %+v", got)
			}
			tr.expectNoVolumes()
			if got := tr.run(open...); got.Error == nil || got.Error.Code != "request_id_conflict" {
				t.Fatalf("expected request_id_conflict, got %+v", got)
			}
			if got := tr.mustRun("evidence", s.ID).Evidence; got.Outcome != session.OutcomeFailed || got.ArtifactsCount == 0 {
				t.Fatalf("unexpected evidence: %+v", got)
			}
		})
	}
}

// Nobody runs kottos when the lease ends, so the environment has to end itself.
func TestLeaseEndsWithoutCaller(t *testing.T) {
	for name, command := range map[string]string{
		"command runs":  detaching + "exec ./echo",
		"command ended": detaching + "./echo & sleep 1",
	} {
		t.Run(name, func(t *testing.T) {
			tr := newTrial(t, command)
			s := tr.mustRun("open", tr.project, "--ttl", "4s", "--evidence-ttl", "8s").Session
			environment := environmentOf(t, s.PID)
			time.Sleep(time.Until(s.ExpiresAt.Add(-time.Second)))
			if _, err := ask(s.Endpoint); err != nil {
				t.Fatalf("the endpoint ended before the lease: %v", err)
			}
			tr.expectEnded(environment, 6*time.Second)

			if got := tr.mustRun("status", s.ID).Session; got.State != session.StateExpired {
				t.Fatalf("expected an expired session, got %+v", got)
			}
			tr.expectNoVolumes()
			if got := tr.mustRun("evidence", s.ID).Evidence; got.ArtifactsCount == 0 {
				t.Fatalf("unexpected evidence: %+v", got)
			}
			time.Sleep(time.Until(s.ExpiresAt.Add(8 * time.Second)))
			if got := tr.run("evidence", s.ID); got.Error == nil || got.Error.Code != "evidence_expired" {
				t.Fatalf("expected evidence_expired, got %+v", got)
			}
			for _, dir := range []string{"evidence", "sessions"} {
				if left, _ := os.ReadDir(filepath.Join(tr.stateDir, dir)); len(left) > 0 {
					t.Errorf("left in %s: %v", dir, left)
				}
			}
		})
	}
}

// A process that never stops writing to the log must not hold up anything.
func TestBusyLogDelaysNothing(t *testing.T) {
	const noise = "while :; do echo noise; done & "
	t.Run("lease", func(t *testing.T) {
		tr := newTrial(t, noise+"./echo & sleep 2.5")
		s := tr.mustRun("open", tr.project, "--ttl", "3s").Session
		environment := environmentOf(t, s.PID)
		tr.expectEnded(environment, time.Until(s.ExpiresAt.Add(3*time.Second)))
	})
	t.Run("immediate exit", func(t *testing.T) {
		tr := newTrial(t, "")
		tr.writeProfile(noise+"exit 0", "")
		if got := tr.run("open", tr.project); got.Error == nil || got.Error.Code != "start_failed" {
			t.Fatalf("expected start_failed, got %+v", got)
		}
	})
}

func TestStartReportsExitStatus(t *testing.T) {
	tr := newTrial(t, "exit 42")
	for range 20 {
		if got := tr.run("open", tr.project); got.Error == nil || !strings.Contains(got.Error.Message, "exit status 42") {
			t.Fatalf("expected exit status 42, got %+v", got.Error)
		}
	}
}

// However it is stopped, the command gets one signal and the time to finish.
func TestStopLetsCommandFinish(t *testing.T) {
	for name, tc := range map[string]struct {
		ttl, needs string
		stop       func(*trial, *session.Session)
	}{
		"close": {"60s", "1", func(tr *trial, s *session.Session) {
			// Stopping takes longer than this, and must not use it up.
			tr.mustRun("close", s.ID, "--evidence-ttl", "900ms")
		}},
		"killed supervisor": {"60s", "1", func(_ *trial, s *session.Session) { _ = syscall.Kill(s.PID, syscall.SIGKILL) }},
		"close after the supervisor was killed": {"60s", "2", func(tr *trial, s *session.Session) {
			_ = syscall.Kill(s.PID, syscall.SIGKILL)
			waitForFile(tr.t, filepath.Join(s.ArtifactsDir, "signals"))
			tr.mustRun("close", s.ID)
		}},
		"parallel closes": {"60s", "2", func(tr *trial, s *session.Session) {
			var wg sync.WaitGroup
			for i := range 3 {
				wg.Go(func() {
					time.Sleep(time.Duration(i) * 300 * time.Millisecond)
					_ = tr.command("close", s.ID).Run()
				})
			}
			wg.Wait()
		}},
		"lease": {"3s", "1", func(*trial, *session.Session) {}},
		"close just before the lease ends": {"4s", "2", func(tr *trial, s *session.Session) {
			time.Sleep(time.Until(s.ExpiresAt.Add(-700 * time.Millisecond)))
			tr.mustRun("close", s.ID)
		}},
		"status just after the lease ended": {"3s", "2.4", func(tr *trial, s *session.Session) {
			time.Sleep(time.Until(s.ExpiresAt.Add(200 * time.Millisecond)))
			tr.mustRun("status", s.ID)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newTrial(t, `cd "$KOTTOS_ARTIFACTS"; trap 'echo TERM >> signals' TERM
"$OLDPWD/echo" & while [ ! -e signals ]; do sleep 0.1; done; sleep `+tc.needs+`; echo TERM > finished`)
			s := tr.mustRun("open", tr.project, "--ttl", tc.ttl).Session
			environment := environmentOf(t, s.PID)
			tc.stop(tr, s)
			tr.expectEnded(environment, 8*time.Second)
			for _, file := range []string{"signals", "finished"} {
				if data, err := os.ReadFile(filepath.Join(s.ArtifactsDir, file)); err != nil || string(data) != "TERM\n" {
					t.Errorf("%s: %q, %v", file, data, err)
				}
			}
		})
	}
}
