package cli

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nostreka/kottos/internal/session"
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

// runPolicy lets runs start on a disk that is almost full.
func (h *testHost) runPolicy() string {
	return h.write("policy.json", 0o600, `{"version": 1, "cache": {"min_free_percent": 1}}`)
}

// runIn runs `kottos run` in dir of the caller's machine.
func (h *testHost) runIn(dir string, args ...string) (code int, stdout, stderr string) {
	h.t.Helper()
	cmd := h.onCaller("CHOSEN=it's $HOME", append([]string{h.kottos, "run", "--policy", h.runPolicy()}, args...)...)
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
	if code, out, _ := h.runIn(sub, "sh", "-c", script, "sh", h.dir, home, h.stateDir); code != 0 || out != "/tmp/home:\n.cache\n.cargo\n\n"+h.dir+":\nproject\n" && out != h.dir+":\nproject\n\n/tmp/home:\n.cache\n.cargo\n" {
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

// hostRun is a `kottos run` that is still going.
type hostRun struct {
	h        *testHost
	client   *exec.Cmd
	out      bytes.Buffer
	messages string
}

func (h *testHost) startRun(dir string, args ...string) *hostRun {
	h.t.Helper()
	r := &hostRun{h: h, client: h.onCaller("", append([]string{h.kottos, "run", "--policy", h.runPolicy(), "--json"}, args...)...)}
	r.client.Dir = dir
	messages, err := os.Create(filepath.Join(h.t.TempDir(), "stderr"))
	if err != nil {
		h.t.Fatal(err)
	}
	defer messages.Close()
	r.messages = messages.Name()
	r.client.Stdout, r.client.Stderr = &r.out, messages
	if err := r.client.Start(); err != nil {
		h.t.Fatal(err)
	}
	return r
}

// output is what the command has printed so far.
func (r *hostRun) output() string {
	data, _ := os.ReadFile(r.messages)
	return string(data)
}

func (r *hostRun) waitFor(text string) {
	r.h.t.Helper()
	r.h.waitUntil(text, func() bool { return strings.Contains(r.output(), text) })
}

func (r *hostRun) end() jsonEnvelope {
	r.h.t.Helper()
	_ = r.client.Wait()
	return r.h.decode(r.out.Bytes(), r.client.Args)
}

// runOwners lists the processes on the host that own a command.
func (h *testHost) runOwners() (owners []int) {
	for _, path := range processesWithEnv(h.t, "KOTTOS_STATE_DIR="+h.stateDir) {
		dir := filepath.Dir(path)
		cmdline, _ := os.ReadFile(filepath.Join(dir, "cmdline"))
		if strings.HasSuffix(string(cmdline), "\x00"+runOwnerCommand+"\x00") {
			pid, _ := strconv.Atoi(filepath.Base(dir))
			owners = append(owners, pid)
		}
	}
	return owners
}

// counting prints an ID of its own and then numbers, so that the output shows a
// second execution as well as lost or repeated lines.
const counting = `cat /proc/sys/kernel/random/uuid; i=0; while [ $i -lt 400 ]; do i=$((i+1)); echo $i; sleep 0.01; done; exit 5`

func checkCounting(t *testing.T, output string) (id string) {
	t.Helper()
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		if !strings.HasPrefix(line, "kottos: ") {
			lines = append(lines, line)
		}
	}
	for i, line := range lines[1:] {
		if line != strconv.Itoa(i+1) {
			t.Fatalf("line %d is %q", i+1, line)
		}
	}
	if len(lines) != 401 {
		t.Fatalf("got %d lines", len(lines))
	}
	return lines[0]
}

// A command outlives its connections and its caller and runs only once.
func TestHostRunLostConnection(t *testing.T) {
	h := newTestHost(t)
	project := h.project()

	run := h.startRun(project, "--request-id", "first", "sh", "-c", counting)
	for _, line := range []string{"\n50\n", "\n200\n"} {
		run.waitFor(line)
		h.killSSH(" run ")
	}
	if got := run.end(); !got.OK || got.Run.ExitCode != 5 || got.Run.Snapshot.Source != project {
		t.Fatalf("unexpected result %s", run.out.String())
	}
	id := checkCounting(t, run.output())

	// The same request returns the same result, with and without the command.
	for _, args := range [][]string{{"sh", "-c", counting}, nil} {
		again := h.startRun(project, append([]string{"--request-id", "first"}, args...)...)
		if got := again.end(); !got.OK || got.Run.ExitCode != 5 || checkCounting(t, again.output()) != id {
			t.Errorf("repeating %q gives %s", args, again.out.String())
		}
	}

	// Two callers at once, of which one dies, and a third that comes later.
	one := h.startRun(project, "--request-id", "second", "sh", "-c", counting)
	two := h.startRun(project, "--request-id", "second", "sh", "-c", counting)
	one.waitFor("\n20\n")
	if owners := h.runOwners(); len(owners) != 1 {
		t.Errorf("owners %v", owners)
	}
	_ = one.client.Process.Kill()
	_ = one.client.Wait()
	three := h.startRun(project, "--request-id", "second")
	if got := two.end(); !got.OK {
		t.Errorf("the second caller got %s", two.out.String())
	}
	if got := three.end(); !got.OK || checkCounting(t, two.output()) != checkCounting(t, three.output()) {
		t.Errorf("the third caller got %s", three.out.String())
	}

	h.write("project/sub/new file", 0o644, "changed")
	for want, args := range map[string][]string{
		"request_id_conflict": {"--request-id", "first", "sh", "-c", counting},
		"run_not_found":       {"--request-id", "unknown"},
		"invalid_arguments":   {"--request-id", "first", "--cancel", "true"},
	} {
		if got := h.startRun(project, args...).end(); got.OK || got.Error.Code != want {
			t.Errorf("%v: got %+v, want %s", args, got.Error, want)
		}
	}
	h.expectNothingLeft()
}

// stubborn has a second process that ignores the request to stop.
const stubborn = `trap 'echo stopping; exit 0' TERM; (trap '' TERM; while :; do sleep 0.1; done) & echo started; while :; do sleep 0.1; done`

func TestHostRunStopped(t *testing.T) {
	for name, test := range map[string]struct {
		timeout, want, output string
		stop                  func(*hostRun)
	}{
		"ctrl-c": {"1m", "canceled", "stopping", func(r *hostRun) { _ = r.client.Process.Signal(os.Interrupt) }},
		"ctrl-c without a connection": {"1m", "canceled", "", func(r *hostRun) {
			r.h.killSSH(" run ")
			_ = r.client.Process.Signal(os.Interrupt)
		}},
		"cancel": {"1m", "canceled", "stopping", func(r *hostRun) {
			if got := r.h.startRun(r.client.Dir, "--request-id", "id", "--cancel").end(); got.OK || got.Error.Code != "canceled" {
				r.h.t.Errorf("--cancel gives %+v", got.Error)
			}
		}},
		"timeout": {"2s", "timeout", "stopping", func(*hostRun) {}},
		"killed owner": {"1m", "run_lost", "", func(r *hostRun) {
			for _, pid := range r.h.runOwners() {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newTestHost(t)
			project := h.project()
			script := stubborn + " # " + h.dir // tells the processes of the cases apart
			run := h.startRun(project, "--request-id", "id", "--timeout", test.timeout, "sh", "-c", script)
			run.waitFor("started")
			began := time.Now()
			test.stop(run)
			if got := run.end(); got.OK || got.Error.Code != test.want || !strings.Contains(run.output(), test.output) {
				t.Errorf("got %s, output %q", run.out.String(), run.output())
			}
			if took := time.Since(began); took > 12*time.Second {
				t.Errorf("stopping took %s", took)
			}
			// Asking again neither starts the command nor changes what is known.
			if got := h.startRun(project, "--request-id", "id").end(); got.OK || got.Error.Code != test.want {
				t.Errorf("later the result is %+v", got.Error)
			}
			h.waitUntil("all processes of the command to end", func() bool { return !processWithArgument(script) })
			h.onHost("status") // removes the files of the killed owner
			h.expectNothingLeft()
		})
	}
}

// processWithArgument reports whether a process with this argument runs.
func processWithArgument(arg string) bool {
	files, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, file := range files {
		if data, _ := os.ReadFile(file); strings.Contains(string(data), "\x00"+arg+"\x00") && !strings.Contains(string(data), "\x00run\x00") {
			return true
		}
	}
	return false
}

// Without a reader, as in `kottos run ... | head`, the command ends.
func TestHostRunReaderGone(t *testing.T) {
	h := newTestHost(t)
	client := h.onCaller("", h.kottos, "run", "--policy", h.runPolicy(), "sh", "-c", "while :; do echo line; sleep 0.1; done")
	client.Dir = h.project()
	out, err := client.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadFull(out, make([]byte, 5))
	_ = out.Close()
	_ = client.Wait()
	if code := client.ProcessState.ExitCode(); code != exitRunFailed {
		t.Errorf("exit status %d", code)
	}
	h.expectNothingLeft()
}

// A reader that pauses after the command has ended still gets all of its output.
func TestHostRunSlowReader(t *testing.T) {
	h := newTestHost(t)
	// More than the buffers on the way hold, but little enough for the command to
	// end during the pause.
	const size = 2_500_000
	client := h.onCaller("", h.kottos, "run", "--policy", h.runPolicy(), "head", "-c", strconv.Itoa(size), "/dev/zero")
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
	cmd := exec.Command(h.kottos, "run", "--policy", h.runPolicy(), "--json", "sh", "-c", "pwd >&2; exit 3")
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

// Runs of a project share what they leave in ~/.cache, until the tools change.
func TestHostRunCache(t *testing.T) {
	h := newTestHost(t)
	project := h.project()
	run := func(args ...string) *commandRun {
		t.Helper()
		code, out, messages := h.runIn(project, append([]string{"--json"}, args...)...)
		env := h.decode([]byte(out), args)
		if code != 0 || env.Run == nil {
			t.Fatalf("%v: code %d, %s%s", args, code, out, messages)
		}
		return env.Run
	}
	add := []string{"sh", "-c", `mkdir -p "$GOMODCACHE" && touch "$GOMODCACHE/$1"`, "sh"}
	// Two runs write at the same time, and the second one starts during the first.
	const both = `mkdir -p ~/.cache && touch ~/.cache/$1; i=0; while [ $i -lt 200 ]; do [ -e ~/.cache/$2 ] && exit 0; i=$((i+1)); sleep 0.1; done; exit 1`
	done := make(chan *commandRun)
	go func() {
		_, out, _ := h.runIn(project, "--json", "sh", "-c", both, "sh", "a", "b")
		done <- h.decode([]byte(out), "run").Run
	}()
	second := run("sh", "-c", both, "sh", "b", "a")
	first := <-done
	if first == nil || first.ExitCode != 0 || first.Cache.Reused == second.Cache.Reused || first.Cache.Toolchain != second.Cache.Toolchain {
		t.Errorf("unexpected caches %+v, %+v", first, second)
	}
	run(append(add, "module")...)

	// Another worktree of the repository uses the same cache.
	other := h.path("other worktree")
	if out, err := exec.Command("git", "-C", project, "worktree", "add", "-q", "-b", "other", other).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if code, _, messages := h.runIn(other, "sh", "-c", `cd ~/.cache && ls a b go-mod/module`); code != 0 {
		t.Errorf("another worktree misses the cache: %s", messages)
	}

	empty := []string{"sh", "-c", `[ -z "$(find ~ -type f -size +0)" ] && [ ! -e ~/.cache/a ]`}
	if res := run(append([]string{"--no-cache"}, empty...)...); res.Cache != nil {
		t.Errorf("unexpected cache %+v", res.Cache)
	}
	if res := run(append([]string{"--owner", "somebody"}, empty...)...); res.Cache.Reused || res.Cache.Owner != "somebody" {
		t.Errorf("unexpected cache %+v", res.Cache)
	}
	// A new version of a tool.
	h.write("tools/rustc", 0o755, "#!/bin/sh\n")
	h.setHostPath(filepath.Dir(h.kottos) + ":" + h.path("tools"))
	if res := run(empty...); res.Cache.Reused || res.Cache.Toolchain == first.Cache.Toolchain {
		t.Errorf("unexpected cache %+v", res.Cache)
	}

	if got := *h.mustRun("cache", "list").Caches; len(got) != 3 || got[0].Project != project+"/.git" || got[0].InUse {
		t.Errorf("unexpected caches %+v", got)
	}
	if got := h.mustRun("cache", "gc", "--policy", h.runPolicy(), "--max-bytes", "0").CacheGC; len(got.Removed) != 3 || got.StoreBytes != 0 {
		t.Errorf("unexpected cleanup %+v", got)
	}
	if left, err := os.ReadDir(h.stateDir + "/caches"); err != nil || len(left) > 0 {
		t.Errorf("left: %v, %v", left, err)
	}

	// Almost no disk has 99% free.
	run("--request-id", "before", "true")
	full := h.write("full.json", 0o600, `{"version": 1, "cache": {"min_free_percent": 99}}`)
	code, out, _ := h.runIn(project, "--json", "--policy", full, "true")
	if got := h.decode([]byte(out), "run"); code != exitRunFailed || got.Error == nil || got.Error.Code != "disk_full" {
		t.Errorf("full disk: code %d, %s", code, out)
	}
	if code, out, _ := h.runIn(project, "--json", "--policy", full, "--request-id", "before", "true"); code != 0 {
		t.Errorf("the result of an earlier run: code %d, %s", code, out)
	}
	h.expectNothingLeft()
}

// The cache of a command stays when nobody is connected and everything else goes.
func TestHostRunCacheAfterLostConnection(t *testing.T) {
	h := newTestHost(t)
	project := h.project()
	script := `echo kept > ~/.cache/file; echo started; i=0; while [ $i -lt 60 ]; do i=$((i+1)); sleep 0.1; done; cat ~/.cache/file; exit 4`
	run := h.startRun(project, "--request-id", "id", "sh", "-c", script)
	run.waitFor("started")
	_ = run.client.Process.Kill()
	_ = run.client.Wait()
	h.killSSH(" run ")
	h.waitUntil("the connection to end", func() bool { return len(h.sshProcesses("")) == 0 })

	gc := func() *session.CacheGCResult {
		return h.mustRun("cache", "gc", "--policy", h.runPolicy(), "--max-bytes", "0").CacheGC
	}
	if got := gc(); len(got.Removed) != 0 || len(got.Kept) != 1 || !got.Kept[0].InUse {
		t.Errorf("during the command: %+v", got)
	}
	again := h.startRun(project, "--request-id", "id")
	if got := again.end(); !got.OK || got.Run.ExitCode != 4 || got.Run.Cache == nil || again.output() != "started\nkept\n" {
		t.Errorf("got %s, output %q", again.out.String(), again.output())
	}
	if got := gc(); len(got.Removed) != 1 || len(got.Kept) != 0 {
		t.Errorf("after the command: %+v", got)
	}
	h.expectNothingLeft()
}

// Cargo keeps its downloads, but no credentials or settings.
func TestHostRunCargoHome(t *testing.T) {
	h := newTestHost(t)
	project := h.project()
	write := `cd ~/.cargo && echo 'token = "made-up"' > credentials.toml && echo '[net]' > config.toml && touch registry/crate git/repository`
	if code, _, messages := h.runIn(project, "sh", "-c", write); code != 0 {
		t.Fatalf("code %d, %s", code, messages)
	}
	read := `ls ~/.cargo/registry/crate ~/.cargo/git/repository && [ ! -e ~/.cargo/credentials.toml ] && [ ! -e ~/.cargo/config.toml ]`
	if code, out, messages := h.runIn(project, "sh", "-c", read); code != 0 {
		t.Errorf("code %d, %s%s", code, out, messages)
	}
	if out, err := exec.Command("grep", "-r", "made-up", h.stateDir+"/caches").Output(); err == nil {
		t.Errorf("the token is still in %s", out)
	}
	h.expectNothingLeft()
}
