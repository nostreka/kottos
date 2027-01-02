package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/nostreka/kottos/internal/remote"
	"github.com/nostreka/kottos/internal/session"
)

// testHost is a pair of machines. The host is this one, behind a real sshd on a
// loopback port. The caller lives in a network namespace, so that the same port
// can be used on both sides, and reaches sshd through a Unix socket.
type testHost struct {
	t        *testing.T
	kottos   string
	dir      string
	stateDir string // of the host
	local    string // state directory of the caller
	socket   string
	enter    []string // runs a command on the caller's machine
}

const (
	hostName  = "test-host"
	helperEnv = "KOTTOS_TEST_HELPER"
)

// hostTestBinaries are shared by the tests.
var hostTestBinaries struct {
	once sync.Once
	dir  string
	err  error
}

// runHostTestHelper lets the test binary act on the caller's machine.
func runHostTestHelper() {
	switch os.Getenv(helperEnv) {
	case "":
		return
	case "relay": // as ProxyCommand
		conn, err := net.Dial("unix", os.Args[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		go func() {
			_, _ = io.Copy(conn, os.Stdin)
			_ = conn.(*net.UnixConn).CloseWrite()
		}()
		_, _ = io.Copy(os.Stdout, conn)
	case "fetch":
		req, err := http.NewRequest(http.MethodGet, os.Args[1], nil)
		if err == nil {
			req.Header.Set("Origin", os.Args[1])
			var resp *http.Response
			if resp, err = (&http.Client{Timeout: 5 * time.Second}).Do(req); err == nil {
				_, err = io.Copy(os.Stdout, resp.Body)
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "listen": // until stdin closes
		if _, err := net.Listen("tcp4", os.Args[1]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("listening")
		_, _ = io.Copy(io.Discard, os.Stdin)
	}
	os.Exit(0)
}

func newTestHost(t *testing.T, sshdOptions ...string) *testHost {
	t.Helper()
	t.Parallel()
	missing := t.Skipf
	if os.Getenv("KOTTOS_TEST_SSH") == "require" {
		missing = t.Fatalf
	}
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		if sshd, err = exec.LookPath("/usr/sbin/sshd"); err != nil {
			missing("sshd is not installed")
		}
	}
	for _, tool := range []string{"ssh", "ssh-keygen", "bwrap", "nsenter"} {
		if _, err := exec.LookPath(tool); err != nil {
			missing("%s is not installed", tool)
		}
	}
	realSSH, _ := exec.LookPath("ssh")

	buildTestBinaries(t)
	h := &testHost{t: t, dir: t.TempDir(), stateDir: t.TempDir(), local: t.TempDir()}
	h.kottos = filepath.Join(hostTestBinaries.dir, "bin", "kottos")
	for _, key := range []string{"host-key", "user-key"} {
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", h.path(key)).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen: %v\n%s", err, out)
		}
	}
	h.startCaller()
	port := h.startRelay()

	// The shell startup files of some accounts print something.
	h.write("command.sh", 0o755, `#!/bin/sh
echo "Welcome to the host"
PATH="$(cat '%s')"
export PATH KOTTOS_STATE_DIR='%s' KOTTOS_HOST=must-be-ignored
exec /bin/sh -c "$SSH_ORIGINAL_COMMAND"
`, h.path("host-path"), h.stateDir)
	h.setHostPath(filepath.Dir(h.kottos))
	h.write("sshd_config", 0o600, `Port %d
ListenAddress 127.0.0.1
HostKey %s
AuthorizedKeysFile %s
StrictModes no
UsePAM no
PasswordAuthentication no
PidFile none
ForceCommand %s
%s
`, port, h.path("host-key"), h.path("user-key.pub"), h.path("command.sh"), strings.Join(sshdOptions, "\n"))
	h.write("ssh_config", 0o600, `Host %s
ProxyCommand env %s=relay %s %s
IdentityFile %s
IdentitiesOnly yes
UserKnownHostsFile %s
StrictHostKeyChecking accept-new
`, hostName, helperEnv, testBinary(t), h.socket, h.path("user-key"), h.path("known-hosts"))
	// ssh finds the configuration of the user without looking at HOME, so a
	// wrapper names the one of the test. It also records every ssh process.
	h.write("local-bin/ssh", 0o755, `#!/bin/sh
echo "$$ $*" >> '%s'
exec '%s' -F '%s' "$@"
`, h.path("ssh-processes"), realSSH, h.path("ssh_config"))

	log, err := os.Create(h.path("sshd.log"))
	if err != nil {
		t.Fatal(err)
	}
	server := exec.Command(sshd, "-D", "-e", "-f", h.path("sshd_config"))
	server.Stdout, server.Stderr = log, log
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, s := range h.hostSessions() {
			h.onHost("close", s.ID)
		}
		for _, pid := range h.sshProcesses("") {
			t.Errorf("ssh process %d is left", pid)
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		_ = server.Process.Kill()
		_ = server.Wait()
		_ = log.Close()
		if t.Failed() {
			data, _ := os.ReadFile(h.path("sshd.log"))
			t.Logf("sshd:\n%s", data)
		}
	})
	h.waitUntil("sshd to listen", func() bool {
		data, _ := os.ReadFile(h.path("sshd.log"))
		return strings.Contains(string(data), "Server listening")
	})
	return h
}

// buildTestBinaries builds kottos and the echo application once.
func buildTestBinaries(t *testing.T) {
	t.Helper()
	hostTestBinaries.once.Do(func() {
		b := &hostTestBinaries
		if b.dir, b.err = os.MkdirTemp("", "kottos-test-"); b.err != nil {
			return
		}
		for pkg, name := range map[string]string{"../../cmd/kottos": "bin/kottos", "testdata/echo": "echo"} {
			build := exec.Command("go", "build", "-o", filepath.Join(b.dir, name), ".")
			build.Dir = pkg
			if out, err := build.CombinedOutput(); err != nil {
				b.err = fmt.Errorf("build %s: %v\n%s", pkg, err, out)
			}
		}
	})
	if hostTestBinaries.err != nil {
		t.Fatal(hostTestBinaries.err)
	}
}

func testBinary(t *testing.T) string {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// startCaller creates the network of the calling machine.
func (h *testHost) startCaller() {
	h.t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		h.t.Fatal(err)
	}
	defer r.Close()
	holder := exec.Command("bwrap", "--dev-bind", "/", "/", "--unshare-user", "--unshare-net", "--die-with-parent", "--info-fd", "3", "--", "sleep", "600")
	holder.ExtraFiles = []*os.File{w}
	err = holder.Start()
	_ = w.Close()
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = holder.Process.Kill(); _ = holder.Wait() })
	var info struct {
		PID int `json:"child-pid"`
	}
	if err := json.NewDecoder(r).Decode(&info); err != nil {
		h.t.Fatalf("create a network namespace: %v", err)
	}
	h.enter = []string{"nsenter", "--preserve-credentials", "--user", "--net", "--target", strconv.Itoa(info.PID), "--"}
	h.waitUntil("the network of the caller", func() bool {
		return exec.Command(h.enter[0], append(h.enter[1:], "grep", "-q", "127.0.0.1", "/proc/net/fib_trie")...).Run() == nil
	})
}

// startRelay picks a port for sshd and passes connections on the socket to it.
func (h *testHost) startRelay() int {
	h.t.Helper()
	dir, err := os.MkdirTemp("/tmp", "kottos-") // A socket path must be short.
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = os.RemoveAll(dir) })
	h.socket = filepath.Join(dir, "ssh")
	picked, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		h.t.Fatal(err)
	}
	address := picked.Addr().(*net.TCPAddr)
	_ = picked.Close()
	relay, err := net.Listen("unix", h.socket)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = relay.Close() })
	go func() {
		for {
			client, err := relay.Accept()
			if err != nil {
				return
			}
			go func() {
				defer client.Close()
				server, err := net.Dial("tcp4", address.String())
				if err != nil {
					return
				}
				go func() { _, _ = io.Copy(server, client); _ = server.Close() }()
				_, _ = io.Copy(client, server)
			}()
		}
	}()
	return address.Port
}

func (h *testHost) path(name string) string { return filepath.Join(h.dir, name) }

func (h *testHost) write(name string, perm fs.FileMode, format string, args ...any) string {
	h.t.Helper()
	path := h.path(name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, fmt.Appendf(nil, format, args...), perm); err != nil {
		h.t.Fatal(err)
	}
	return path
}

func (h *testHost) setHostPath(dir string) { h.write("host-path", 0o600, "%s:/usr/bin:/bin", dir) }

// image prepares a profile directory with the echo application.
func (h *testHost) image(name, command string) string {
	h.t.Helper()
	binary, err := os.ReadFile(filepath.Join(hostTestBinaries.dir, "echo"))
	if err != nil {
		h.t.Fatal(err)
	}
	h.write(name+"/echo", 0o755, "%s", binary)
	h.write(name+"/kottos.profile.json", 0o644, `{"version": 1, "name": %q, "command": ["sh", "-c", %q],
"permissions": {"tools": ["sleep"]}, "healthcheck": {"path": "/", "timeout_seconds": 20}}`, name, command)
	return h.path(name)
}

// onCaller prepares a command on the calling machine.
func (h *testHost) onCaller(env string, args ...string) *exec.Cmd {
	args = append(append([]string{}, h.enter...), args...)
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir = h.dir
	cmd.Env = append(os.Environ(), "PATH="+h.path("local-bin")+":"+os.Getenv("PATH"), "KOTTOS_STATE_DIR="+h.local, "XDG_CONFIG_HOME="+h.path("config"), hostEnv+"="+hostName, env)
	return cmd
}

func (h *testHost) command(args ...string) *exec.Cmd {
	return h.onCaller("", append(append([]string{h.kottos}, args...), "--json")...)
}

func (h *testHost) decode(out []byte, args any) jsonEnvelope {
	h.t.Helper()
	var env jsonEnvelope
	if err := json.Unmarshal(out, &env); err != nil {
		h.t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return env
}

// run runs a command for the host, which KOTTOS_HOST names.
func (h *testHost) run(args ...string) jsonEnvelope {
	h.t.Helper()
	out, _ := h.command(args...).Output()
	return h.decode(out, args)
}

func (h *testHost) mustRun(args ...string) jsonEnvelope {
	h.t.Helper()
	env := h.run(args...)
	if !env.OK || env.Host != hostName {
		h.t.Fatalf("%v failed: %+v %+v", args, env, env.Error)
	}
	return env
}

func (h *testHost) mustFail(code string, args ...string) jsonEnvelope {
	h.t.Helper()
	env := h.run(args...)
	if env.OK || env.Error == nil || env.Error.Code != code {
		h.t.Fatalf("%v: expected %s, got %+v %+v", args, code, env, env.Error)
	}
	return env
}

// onHost runs a command directly on the host, without SSH.
func (h *testHost) onHost(args ...string) jsonEnvelope {
	h.t.Helper()
	cmd := exec.Command(h.kottos, append(args, "--json")...)
	cmd.Env = append(os.Environ(), hostEnv+"=", "KOTTOS_STATE_DIR="+h.stateDir)
	out, _ := cmd.Output()
	return h.decode(out, args)
}

func (h *testHost) hostSessions() []session.Session {
	h.t.Helper()
	return *h.onHost("status").Sessions
}

// sshProcesses lists the running ssh processes whose arguments contain text.
func (h *testHost) sshProcesses(text string) []int {
	data, _ := os.ReadFile(h.path("ssh-processes"))
	var pids []int
	for _, line := range strings.Split(string(data), "\n") {
		field, args, _ := strings.Cut(line, " ")
		pid, err := strconv.Atoi(field)
		if err != nil || !strings.Contains(args, text) {
			continue
		}
		cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if err == nil && strings.Contains(string(cmdline), h.path("ssh_config")) {
			pids = append(pids, pid)
		}
	}
	return pids
}

func (h *testHost) killSSH(text string) {
	h.t.Helper()
	pids := h.sshProcesses(text)
	if len(pids) != 1 {
		h.t.Fatalf("expected one ssh process with %q, got %v", text, pids)
	}
	_ = syscall.Kill(pids[0], syscall.SIGKILL)
	h.waitUntil("ssh to end", func() bool { return len(h.sshProcesses(text)) == 0 })
}

func (h *testHost) waitUntil(what string, done func() bool) {
	h.t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if done() {
			return
		}
	}
	h.t.Fatalf("timeout waiting for %s", what)
}

// expectNothingLeft checks both machines after the last session has ended.
func (h *testHost) expectNothingLeft(ids ...string) {
	h.t.Helper()
	for _, id := range ids {
		if left := processesWithEnv(h.t, "KOTTOS_SESSION_ID="+id); len(left) > 0 {
			h.t.Errorf("processes of %s are left: %v", id, left)
		}
	}
	h.waitUntil("processes on the host to end", func() bool {
		return len(processesWithEnv(h.t, "KOTTOS_STATE_DIR="+h.stateDir)) == 0
	})
	if pids := h.sshProcesses(""); len(pids) > 0 {
		h.t.Errorf("ssh processes %v are left", pids)
	}
	for _, dir := range []string{h.stateDir + "/uploads", h.stateDir + "/volumes", h.local + "/tunnels"} {
		if left, _ := os.ReadDir(dir); len(left) > 0 {
			h.t.Errorf("left in %s: %v", dir, left)
		}
	}
	if s := h.hostSessions(); len(s) > 0 {
		h.t.Errorf("sessions are left: %+v", s)
	}
}

// fetch requests a URL on the calling machine.
func (h *testHost) fetch(url string) (map[string]string, error) {
	out, err := h.onCaller(helperEnv+"=fetch", testBinary(h.t), url).Output()
	if err != nil {
		return nil, err
	}
	var seen map[string]string
	return seen, json.Unmarshal(out, &seen)
}

func (h *testHost) expectEndpoint(s *session.Session) map[string]string {
	h.t.Helper()
	seen, err := h.fetch(s.Endpoint)
	if err != nil {
		h.t.Fatalf("endpoint: %v", err)
	}
	if want := strings.TrimPrefix(s.Endpoint, "http://"); seen["host"] != want || seen["origin"] != s.Endpoint {
		h.t.Fatalf("the application at %s saw %v", s.Endpoint, seen)
	}
	return seen
}

func TestHostSession(t *testing.T) {
	h := newTestHost(t)
	dir := h.image("demo", "exec ./echo")

	added := h.mustRun("image", "add", dir).Image
	local, err := session.NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer local.CloseStore()
	if same, _, err := local.AddImage(t.Context(), dir); err != nil || same.ID != added.ID {
		t.Fatalf("the image changed on its way: %+v, %+v, %v", added, same, err)
	}
	h.mustRun("image", "promote", "demo@"+added.ID)

	h.write("over lay/message.txt", 0o644, "it's an overlay")
	open := []string{"open", "demo@" + added.ID, "--overlay", h.path("over lay"), "--request-id", "req 'one' $HOME"}
	opened := h.mustRun(open...)
	s := opened.Session
	if s.Host != hostName || s.Tunnel != "up" || opened.RequestID != "req 'one' $HOME" || s.RequestID != opened.RequestID {
		t.Fatalf("unexpected session: %+v", s)
	}
	if seen := h.expectEndpoint(s); seen["overlay"] != "it's an overlay" {
		t.Fatalf("the application saw %v", seen)
	}
	// A listener on all addresses would answer here too.
	if _, err := h.fetch(strings.Replace(s.Endpoint, "127.0.0.1", "127.0.0.2", 1)); err == nil {
		t.Fatal("the tunnel is not bound to 127.0.0.1 alone")
	}

	again := h.mustRun(open...)
	if !again.Reused || again.Session.ID != s.ID || len(h.sshProcesses("-L")) != 1 {
		t.Fatalf("expected the same session and tunnel, got %+v", again)
	}
	if uploads, _ := os.ReadDir(h.stateDir + "/uploads"); len(uploads) != 1 {
		t.Fatalf("expected only the overlay in use, got %v", uploads)
	}
	if got := h.mustRun("status", s.ID).Session; got.Host != hostName || got.Tunnel != "up" {
		t.Fatalf("unexpected status: %+v", got)
	}

	for _, args := range [][]string{{"status"}, {"status", s.ID}, open} {
		out, err := h.onCaller("", append([]string{h.kottos}, args...)...).Output()
		if err != nil || !strings.Contains(string(out), s.ID) || !strings.Contains(string(out), hostName) {
			t.Fatalf("%v as text: %v\n%s", args, err, out)
		}
	}

	shot := h.write("my shot.png", 0o644, "png")
	if got := h.mustRun("evidence", "add", s.ID, shot, "--kind", "screenshot").Artifacts; len(got) != 1 || got[0].Path != "screenshots/my shot.png" {
		t.Fatalf("unexpected artifacts: %+v", got)
	}
	h.mustFail("invalid_artifact", "evidence", "add", s.ID, h.path("missing.png"))
	note := h.write("note.txt", 0o644, "from here")
	closed := h.mustRun("close", s.ID, "--result", "pass", "--summary", `a "quoted" \ summary; it's fine`, "--artifact", note)
	if closed.Session.Outcome != "passed" || closed.Session.Summary != `a "quoted" \ summary; it's fine` {
		t.Fatalf("unexpected result: %+v", closed.Session)
	}
	if _, err := h.fetch(s.Endpoint); err == nil {
		t.Fatal("the endpoint still answers")
	}
	h.expectNothingLeft(s.ID)
	if !h.mustRun("close", s.ID).AlreadyClosed {
		t.Fatal("expected already_closed")
	}

	if got := h.mustRun("evidence", s.ID).Evidence; got.ArtifactsCount+got.ScreenshotsCount < 3 || got.Overlay.SHA256 == "" {
		t.Fatalf("unexpected evidence: %+v", got)
	}
	if got := h.mustRun("evidence", "logs", s.ID); got.Logs == nil {
		t.Fatalf("no logs: %+v", got)
	}
	bundle := h.path("exports/bundle")
	export := h.mustRun("evidence", "export", s.ID, "--out", bundle).Export
	if export.OutputPath != bundle {
		t.Fatalf("unexpected export: %+v", export)
	}
	for name, want := range map[string]string{
		"artifacts/from-app.txt": "made on the host\n", "artifacts/note.txt": "from here", "artifacts/screenshots/my shot.png": "png",
	} {
		if data, err := os.ReadFile(filepath.Join(bundle, name)); err != nil || string(data) != want {
			t.Errorf("%s: %q, %v", name, data, err)
		}
	}
	if _, err := os.Stat(filepath.Join(bundle, "report.json")); err != nil {
		t.Error(err)
	}
	h.mustFail("invalid_arguments", "evidence", "export", s.ID, "--out", bundle)
	h.mustRun("evidence", "export", s.ID, "--out", bundle+".tar.gz")
	if out, err := exec.Command("tar", "-tzf", bundle+".tar.gz").CombinedOutput(); err != nil || !strings.Contains(string(out), "report.json") {
		t.Errorf("archive: %v\n%s", err, out)
	}
	if left, _ := os.ReadDir(h.path("exports")); len(left) != 2 {
		t.Errorf("unexpected files next to the exports: %v", left)
	}

	if images := *h.mustRun("image", "list").Images; len(images) != 1 {
		t.Fatalf("unexpected images: %+v", images)
	}
	h.mustRun("image", "gc")
	h.expectNothingLeft()
}

func TestHostConnectionLost(t *testing.T) {
	h := newTestHost(t)
	id := h.mustRun("image", "add", h.image("slow", "sleep 3; exec ./echo")).Image.ID
	overlay := filepath.Dir(h.write("overlay/message.txt", 0o644, "hello"))
	open := []string{"open", "slow@" + id, "--overlay", overlay, "--request-id", "req-lost"}

	client := h.command(open...)
	out, err := client.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	var starting session.Session
	h.waitUntil("the session to start", func() bool {
		if all := h.hostSessions(); len(all) == 1 {
			starting = all[0]
		}
		return starting.State == session.StateStarting
	})
	h.killSSH(" open ")
	data, _ := io.ReadAll(out)
	_ = client.Wait()
	if lost := h.decode(data, open); lost.OK || lost.Error.Code != "connection_failed" || lost.RequestID != "req-lost" {
		t.Fatalf("expected connection_failed, got %s", data)
	}

	retried := h.mustRun(open...)
	s := retried.Session
	if !retried.Reused || s.ID != starting.ID || len(h.hostSessions()) != 1 {
		t.Fatalf("expected session %s, got %+v", starting.ID, retried)
	}
	if seen := h.expectEndpoint(s); seen["overlay"] != "hello" {
		t.Fatalf("the application saw %v", seen)
	}

	for _, restore := range [][]string{open, {"connect", s.ID}} {
		h.killSSH("-L")
		if _, err := h.fetch(s.Endpoint); err == nil {
			t.Fatal("the endpoint answers without a tunnel")
		}
		h.waitUntil("the host to notice", func() bool {
			return len(processesWithEnv(t, "KOTTOS_STATE_DIR="+h.stateDir)) == 0
		})
		if got := h.mustRun("status", s.ID).Session; got.State != session.StateRunning || got.Tunnel != "down" {
			t.Fatalf("unexpected status: %+v", got)
		}
		if got := h.mustRun(restore...).Session; got.ID != s.ID || got.Tunnel != "up" || got.Endpoint != s.Endpoint {
			t.Fatalf("%v: %+v", restore, got)
		}
		h.expectEndpoint(s)
	}

	// Another program takes the port while the tunnel is down.
	h.killSSH("-L")
	other := h.onCaller(helperEnv+"=listen", testBinary(t), strings.TrimPrefix(s.Endpoint, "http://"))
	release, err := other.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	listening, err := other.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(listening, make([]byte, len("listening"))); err != nil {
		t.Fatal(err)
	}
	h.mustFail("port_unavailable", open...)
	h.mustFail("port_unavailable", "connect", s.ID)
	_ = release.Close()
	if err := other.Wait(); err != nil {
		t.Fatalf("the other program did not survive: %v", err)
	}
	h.mustRun("connect", s.ID)
	h.expectEndpoint(s)

	// The tunnel also goes when somebody else ends the session.
	h.onHost("close", s.ID)
	h.waitUntil("the tunnel to end", func() bool { return len(h.sshProcesses("-L")) == 0 })
	h.mustFail("session_not_found", "connect", s.ID)
	h.mustRun("close", s.ID)
	h.expectNothingLeft(s.ID)
}

func TestHostParallelRetriesAndExpiry(t *testing.T) {
	h := newTestHost(t)
	id := h.mustRun("image", "add", h.image("demo", "sleep 1; exec ./echo")).Image.ID
	overlay := filepath.Dir(h.write("overlay/message.txt", 0o644, "hello"))

	outputs := make([][]byte, 3)
	var wg sync.WaitGroup
	for i := range outputs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			outputs[i], _ = h.command("open", "demo@"+id, "--overlay", overlay, "--request-id", "req-same", "--ttl", "8s").Output()
		}()
	}
	wg.Wait()
	ids := map[string]bool{}
	started := 0
	for _, out := range outputs {
		env := h.decode(out, "open")
		if !env.OK {
			t.Fatalf("open failed: %s", out)
		}
		ids[env.Session.ID] = true
		if !env.Reused {
			started++
		}
	}
	uploads, _ := os.ReadDir(h.stateDir + "/uploads")
	if len(ids) != 1 || started != 1 || len(h.sshProcesses("-L")) != 1 || len(uploads) != 1 {
		t.Fatalf("sessions %v, started %d, tunnels %v, uploads %v", ids, started, h.sshProcesses("-L"), uploads)
	}

	// Nobody closes the session. Everything goes when its time is over.
	h.waitUntil("the tunnel to end", func() bool { return len(h.sshProcesses("-L")) == 0 })
	for id := range ids {
		if got := h.mustRun("status", id).Session; got.State != session.StateExpired || got.Tunnel != "" {
			t.Fatalf("unexpected status: %+v", got)
		}
		h.mustRun("close", id)
		h.expectNothingLeft(id)
	}
}

// The caller loses its connection during the start and never comes back.
func TestHostAbandonedByCaller(t *testing.T) {
	h := newTestHost(t)
	id := h.mustRun("image", "add", h.image("slow", "sleep 2; exec ./echo")).Image.ID
	overlay := filepath.Dir(h.write("overlay/message.txt", 0o644, "abandoned"))
	client := h.command("open", "slow@"+id, "--overlay", overlay, "--request-id", "req-gone", "--ttl", "6s")
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	h.waitUntil("the session to start", func() bool { return len(h.hostSessions()) == 1 })
	s := h.hostSessions()[0]
	_ = client.Process.Kill()
	h.killSSH(" open ")
	_ = client.Wait()

	// Asking for the state would clean up, so look only at the processes.
	tag := "KOTTOS_SESSION_ID=" + s.ID
	if len(processesWithEnv(t, tag)) == 0 {
		t.Fatal("the environment did not survive the lost connection")
	}
	h.waitUntil("the lease to end", func() bool { return len(processesWithEnv(t, tag)) == 0 })
	h.waitUntil("the session to expire", func() bool { return h.onHost("status", s.ID).Session.State == session.StateExpired })
	h.expectNothingLeft(s.ID)
	if got := h.mustRun("evidence", s.ID).Evidence; got.Outcome != session.OutcomeExpired || got.ArtifactsCount == 0 {
		t.Fatalf("unexpected evidence: %+v", got)
	}
}

func TestHostCanceledAndInterrupted(t *testing.T) {
	h := newTestHost(t)
	id := h.mustRun("image", "add", h.image("slow", "sleep 10; exec ./echo")).Image.ID

	client := h.command("open", "slow@"+id, "--request-id", "req-cancel")
	var out strings.Builder
	client.Stdout = &out
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	h.waitUntil("the session to start", func() bool { return len(h.hostSessions()) == 1 })
	_ = client.Process.Signal(os.Interrupt)
	_ = client.Wait()
	if got := h.decode([]byte(out.String()), "open"); got.OK || got.Error.Code != "canceled" {
		t.Fatalf("expected canceled, got %s", out.String())
	}
	h.expectNothingLeft()

	// A connection that ends during the transfer leaves no files and no session.
	big := h.write("big/data", 0o644, "")
	if err := os.Truncate(big, 4<<30); err != nil {
		t.Fatal(err)
	}
	client = h.command("open", "slow@"+id, "--overlay", filepath.Dir(big))
	out.Reset()
	client.Stdout = &out
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	h.waitUntil("the transfer to start", func() bool {
		found, _ := filepath.Glob(h.stateDir + "/uploads/*/*/*/data")
		return len(found) == 1
	})
	h.killSSH(" open ")
	_ = client.Wait()
	if got := h.decode([]byte(out.String()), "open"); got.OK || got.Error.Code != "connection_failed" {
		t.Fatalf("expected connection_failed, got %s", out.String())
	}
	h.expectNothingLeft()
}

func TestHostSnapshot(t *testing.T) {
	h := newTestHost(t)
	h.write("project/file", 0o644, "committed")
	project := h.path("project")
	for _, args := range [][]string{
		{"init", "-q"}, {"add", "."},
		{"-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-q", "-m", "first"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", project}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	h.write("project/file", 0o644, "changed")
	h.write("project/new", 0o755, "new")
	onHost := t.TempDir()
	out := filepath.Join(onHost, "a", "it's a copy")

	s := h.mustRun("snapshot", project, "--out", out).Snapshot
	if s.Path != out || s.Source != project || s.Files != 2 || s.Head == "" {
		t.Errorf("unexpected snapshot %+v", s)
	}
	status, err := exec.Command("git", "-C", out, "status", "--porcelain").Output()
	if want := " M file\n?? new\n"; err != nil || string(status) != want {
		t.Errorf("status of the copy: %q, want %q (%v)", status, want, err)
	}
	h.mustFail("invalid_arguments", "snapshot", project, "--out", out)
	h.mustFail("invalid_arguments", "snapshot", project)
	h.mustFail("not_a_worktree", "snapshot", h.path("local-bin"), "--out", filepath.Join(onHost, "b"))

	// A transfer that is cut or canceled leaves nothing on the host.
	if err := os.Truncate(h.write("project/big", 0o644, ""), 900<<20); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(onHost, "cut", "copy")
	for want, interrupt := range map[string]func(*os.Process){
		"connection_failed": func(*os.Process) { h.killSSH(" snapshot ") },
		"canceled":          func(p *os.Process) { _ = p.Signal(os.Interrupt) },
	} {
		client := h.command("snapshot", project, "--out", target)
		var answer strings.Builder
		client.Stdout = &answer
		if err := client.Start(); err != nil {
			t.Fatal(err)
		}
		h.waitUntil("the transfer to start", func() bool {
			found, _ := filepath.Glob(filepath.Join(filepath.Dir(target), ".*", "tree", "big"))
			return len(found) == 1
		})
		interrupt(client.Process)
		_ = client.Wait()
		if got := h.decode([]byte(answer.String()), "snapshot"); got.OK || got.Error.Code != want {
			t.Errorf("expected %s, got %s", want, answer.String())
		}
		h.waitUntil("the host to clean up", func() bool {
			left, err := os.ReadDir(filepath.Dir(target))
			return err == nil && len(left) == 0
		})
	}
	h.expectNothingLeft()
}

func TestHostErrors(t *testing.T) {
	h := newTestHost(t)
	broken := h.mustRun("image", "add", h.image("broken", "exit 3")).Image
	h.mustFail("start_failed", "open", "broken@"+broken.ID)
	if got := h.mustFail("profile_not_found", "open", "./broken"); !strings.Contains(got.Error.Message, "image add") {
		t.Errorf("no hint in %q", got.Error.Message)
	}
	h.mustFail("invalid_overlay", "open", "broken@"+broken.ID, "--overlay", h.path("missing"))
	h.mustFail("permission_denied", "open", "broken@"+broken.ID, "--overlay", os.TempDir())
	h.mustFail("profile_not_found", "image", "add", t.TempDir())
	h.mustFail("invalid_arguments", "status", "--host", "-oProxyCommand=touch "+h.path("injected"))
	h.mustFail("connection_failed", "status", "--host", "127.0.0.1:1")

	s := h.mustRun("open", "good@"+h.mustRun("image", "add", h.image("good", "exec ./echo")).Image.ID).Session
	if got := h.onHost("version"); got.Build == nil {
		t.Fatalf("unexpected version: %+v", got)
	}
	if got := h.mustRun("version", "--host", hostName); got.Build == nil {
		t.Fatalf("unexpected version: %+v", got)
	}
	h.mustRun("close", s.ID)
	h.expectNothingLeft()

	h.setHostPath(t.TempDir())
	h.mustFail("remote_unavailable", "status")
	for _, answer := range []string{
		`{"ok": false, "command": "__remote", "error": {"code": "unknown_command", "message": "unknown command"}}`,
		"kottos-remote 99",
	} {
		h.write("other/kottos", 0o755, "#!/bin/sh\necho '%s'\nexit 1\n", answer)
		h.setHostPath(h.path("other"))
		h.mustFail("incompatible_protocol", "status")
	}
}

func TestHostRefusesForwarding(t *testing.T) {
	h := newTestHost(t, "AllowTcpForwarding no")
	id := h.mustRun("image", "add", h.image("demo", "exec ./echo")).Image.ID
	h.mustFail("forwarding_refused", "open", "demo@"+id)
	h.expectNothingLeft()
}

// cutBetweenEntries returns the part of an archive before its second file.
func cutBetweenEntries(t *testing.T, item remote.Item) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := remote.Pack(t.Context(), &buf, []remote.Item{item}); err != nil {
		t.Fatal(err)
	}
	cut := bytes.Index(buf.Bytes(), []byte(item.Name+"/second"))
	if cut <= 0 || cut%512 != 0 {
		t.Fatalf("no entry boundary at %d", cut)
	}
	return buf.Bytes()[:cut]
}

func TestTransferCutBetweenEntries(t *testing.T) {
	src, dir := t.TempDir(), t.TempDir()
	for _, name := range []string{"first", "second"} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// To the host: the overlay is incomplete, so nothing may start.
	image := filepath.Join(dir, "image")
	if err := os.Mkdir(image, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(image, "kottos.profile.json"), []byte(`{"version":1,"name":"demo","command":["sleep","60"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(dir, "state")
	id := runJSON(t, "image", "add", image, "--state-dir", stateDir).Image.ID
	var out bytes.Buffer
	code := RunContext(t.Context(), []string{remote.Command, "1", "open", "--json", "--files", "--state-dir", stateDir,
		"--overlay", "0/overlay", "--request-id", "req-cut", "--", "demo@" + id},
		IO{In: bytes.NewReader(cutBetweenEntries(t, remote.Item{Name: "0/overlay", Path: src})), Out: &out})
	if code == 0 || !strings.Contains(out.String(), "receive files") {
		t.Errorf("an incomplete overlay was accepted: %s", out.String())
	}
	for _, s := range *runJSON(t, "status", "--all", "--state-dir", stateDir).Sessions {
		t.Errorf("a session was started: %+v", s)
		runCLI("close", s.ID, "--state-dir", stateDir)
	}
	if left, _ := os.ReadDir(filepath.Join(stateDir, "uploads")); len(left) != 0 {
		t.Errorf("uploads are left: %v", left)
	}

	// From the host: the bundle is incomplete, so none may appear, whether ssh
	// noticed the interruption or not.
	answer, err := json.Marshal(jsonEnvelope{OK: true, Command: "evidence", Export: &session.ExportResult{Format: "dir"}})
	if err != nil {
		t.Fatal(err)
	}
	data := append([]byte(remote.Greeting()+"\n"+string(answer)+"\n"), cutBetweenEntries(t, remote.Item{Name: "bundle", Path: src})...)
	if err := os.WriteFile(filepath.Join(dir, "answer"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	exports := filepath.Join(dir, "exports")
	for exit, want := range map[int]string{0: "internal_error", 255: "connection_failed"} {
		script := fmt.Sprintf("#!/bin/sh\ncat '%s/answer'\nexit %d\n", dir, exit)
		if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		_, text, _ := runCLI("evidence", "export", "ses_ab", "--host", "host", "--out", filepath.Join(exports, "bundle"), "--json")
		var env jsonEnvelope
		if err := json.Unmarshal([]byte(text), &env); err != nil || env.OK || env.Error.Code != want {
			t.Errorf("exit %d: expected %s, got %s", exit, want, text)
		}
		if left, _ := os.ReadDir(exports); len(left) != 0 {
			t.Errorf("exit %d: left %v", exit, left)
		}
	}
}

func TestConnectNeedsHost(t *testing.T) {
	t.Setenv(hostEnv, "")
	code, _, stderr := runCLI("connect", "ses_ab")
	if code == 0 || !strings.Contains(stderr, "invalid_arguments") {
		t.Fatalf("unexpected result %d: %s", code, stderr)
	}
	if _, _, err := parseArgs([]string{"open", "x", "--port", "1"}); err == nil {
		t.Fatal("an internal flag was accepted")
	}
}
