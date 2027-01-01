package cli

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// project creates a Git worktree with a committed and a new file on the
// caller's machine.
func (h *testHost) project() string {
	h.t.Helper()
	h.write("project/sub/file", 0o644, "committed")
	dir := h.path("project")
	for _, args := range [][]string{
		{"init", "-q"}, {"add", "."},
		{"-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-q", "-m", "first"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			h.t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	h.write("project/sub/new file", 0o644, "new")
	return dir
}

// runIn runs `kottos run` in dir of the caller's machine.
func (h *testHost) runIn(dir string, args ...string) (code int, stdout, stderr string) {
	h.t.Helper()
	cmd := h.onCaller("CHOSEN=it's $HOME", append([]string{h.kottos, "run"}, args...)...)
	cmd.Dir = dir
	var out, messages bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &messages
	_ = cmd.Run()
	return cmd.ProcessState.ExitCode(), out.String(), messages.String()
}

func TestHostRun(t *testing.T) {
	h := newTestHost(t)
	project := h.project()
	sub := filepath.Join(project, "sub")

	// Arguments, directory, chosen variables, both outputs and the exit status.
	script := `pwd; cat "$1"; printf '|%s|%s|%s' "$CHOSEN" "$GIVEN" "$KOTTOS_STATE_DIR"; echo problem >&2; touch left; exit 7`
	code, out, messages := h.runIn(sub, "--env", "CHOSEN", "--env", "GIVEN=a b", "sh", "-c", script, "sh", "new file")
	if want := sub + "\nnew|it's $HOME|a b|"; code != 7 || out != want || messages != "problem\n" {
		t.Errorf("code %d, stdout %q, stderr %q, want stdout %q", code, out, messages, want)
	}
	if _, err := os.Stat(filepath.Join(sub, "left")); !os.IsNotExist(err) {
		t.Errorf("the run wrote to the worktree of the caller: %v", err)
	}
	if code, _, _ := h.runIn(sub, "sh", "-c", "kill -9 $$"); code != 137 {
		t.Errorf("a killed command gives %d", code)
	}
	if code, _, messages := h.runIn(sub, "no-such-program"); code != 127 || !strings.Contains(messages, "no-such-program") {
		t.Errorf("a missing program gives %d, %q", code, messages)
	}

	// The private home directory and the state of kottos are out of reach.
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	script = `ls -A "$HOME" "$1" 2>&1; ls -d "$3" /run/user 2>/dev/null; [ "$(ls -A "$2" 2>/dev/null | wc -l)" -le 1 ]`
	if code, out, _ := h.runIn(sub, "sh", "-c", script, "sh", h.dir, home, h.stateDir); code != 0 || out != "/tmp/home:\n\n"+h.dir+":\nproject\n" && out != h.dir+":\nproject\n\n/tmp/home:\n" {
		t.Errorf("code %d, the command sees %q", code, out)
	}

	// The result counts the processes that the command started, also in the
	// background, and the command ends with all of them.
	busy := `(i=0; while [ $i -lt 300000 ]; do i=$((i+1)); done) & wait; sleep 300 & exit 0`
	code, out, messages = h.runIn(sub, "--json", "--same-output", "uname -s", "--", "sh", "-c", "echo output; "+busy)
	run := h.decode([]byte(out), "run").Run
	if code != 0 || messages != "output\n" || run == nil {
		t.Fatalf("code %d, stdout %q, stderr %q", code, out, messages)
	}
	if run.CPUMS < 50 || run.MemoryPeakBytes == 0 || run.DurationMS <= 0 || run.DurationMS > 60_000 {
		t.Errorf("unexpected resources %+v", run.RunResult)
	}
	if run.Dir != sub || run.Snapshot.Source != project || run.Snapshot.Files != 2 || run.SameOutput[0].Output != "Linux" {
		t.Errorf("unexpected run %+v, %+v", run, run.Snapshot)
	}

	for want, args := range map[string][]string{
		"invalid_arguments": {"--env", "NOT_SET_ANYWHERE", "true"},
		// The network of the test is the only thing that differs between the machines.
		"tool_mismatch": {"--same-output", "readlink /proc/self/ns/net", "true"},
		"secret_files":  {"true"},
	} {
		if want == "secret_files" {
			h.write("project/.env", 0o600, "")
		}
		code, out, _ := h.runIn(sub, append([]string{"--json"}, args...)...)
		if got := h.decode([]byte(out), args); code != exitRunFailed || got.Error == nil || got.Error.Code != want {
			t.Errorf("%v: code %d, %s, want %s", args, code, out, want)
		}
		_ = os.Remove(h.path("project/.env"))
	}
	h.expectNothingLeft()
}

func TestHostRunInterrupted(t *testing.T) {
	h := newTestHost(t)
	project := h.project()
	// The second process ignores the request to stop.
	script := `trap 'echo stopping; exit 0' TERM; (trap '' TERM; while :; do sleep 0.1; done) & echo started; while :; do sleep 0.1; done`
	for want, interrupt := range map[string]func(*os.Process){
		"connection_failed": func(*os.Process) { h.killSSH(" run ") },
		"canceled":          func(p *os.Process) { _ = p.Signal(os.Interrupt) },
		"":                  func(p *os.Process) { _ = p.Kill() },
	} {
		client := h.onCaller("", h.kottos, "run", "--json", "sh", "-c", script)
		client.Dir = project
		var out bytes.Buffer
		messages, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
		if err != nil {
			t.Fatal(err)
		}
		client.Stdout, client.Stderr = &out, messages
		if err := client.Start(); err != nil {
			t.Fatal(err)
		}
		output := func() string { data, _ := os.ReadFile(messages.Name()); return string(data) }
		h.waitUntil("the command to start", func() bool { return strings.Contains(output(), "started") })
		began := time.Now()
		interrupt(client.Process)
		_ = client.Wait()
		_ = messages.Close()
		if want != "" {
			if got := h.decode([]byte(out.String()), "run"); got.OK || got.Error.Code != want {
				t.Errorf("expected %s, got %s", want, out.String())
			}
		}
		if want == "canceled" && !strings.Contains(output(), "stopping") {
			t.Errorf("the command could not finish: %q", output())
		}
		h.waitUntil("the files on the host to go", func() bool {
			left, err := os.ReadDir(h.stateDir + "/uploads")
			return err == nil && len(left) == 0
		})
		if took := time.Since(began); took > 12*time.Second {
			t.Errorf("stopping after %q took %s", want, took)
		}
		h.waitUntil("ssh to end", func() bool { return len(h.sshProcesses("")) == 0 })
	}
	h.expectNothingLeft()
}

// A reader that pauses after the command has ended still gets all of its output.
func TestHostRunSlowReader(t *testing.T) {
	h := newTestHost(t)
	// More than the buffers on the way hold, but little enough for the command to
	// end during the pause.
	const size = 2_500_000
	client := h.onCaller("", h.kottos, "run", "head", "-c", strconv.Itoa(size), "/dev/zero")
	client.Dir = h.project()
	out, err := client.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(8 * time.Second)
	n, _ := io.Copy(io.Discard, out)
	if err := client.Wait(); err != nil || n != size {
		t.Errorf("got %d of %d bytes, %v", n, size, err)
	}
	h.expectNothingLeft()
}

// A run on this machine works like one on a host, but without SSH.
func TestRunHere(t *testing.T) {
	h := newTestHost(t)
	project := h.project()
	cmd := exec.Command(h.kottos, "run", "--json", "sh", "-c", "pwd >&2; exit 3")
	cmd.Dir = project
	cmd.Env = append(os.Environ(), hostEnv+"=", "KOTTOS_STATE_DIR="+h.stateDir)
	var messages bytes.Buffer
	cmd.Stderr = &messages
	out, _ := cmd.Output()
	env := h.decode(out, "run")
	if cmd.ProcessState.ExitCode() != 3 || !env.OK || env.Host != "" || env.Run.ExitCode != 3 || messages.String() != project+"\n" {
		t.Errorf("exit %d, stderr %q, %s", cmd.ProcessState.ExitCode(), messages.String(), out)
	}
	h.expectNothingLeft()
}
