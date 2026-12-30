package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/kottos/internal/profile"
	"github.com/nostreka/kottos/internal/sandbox"
)

// project is a synthetic project whose profile runs a shell script.
type project struct {
	dir     string
	mgr     *Manager
	profile *profile.Profile
}

func newProject(t *testing.T, script string) *project {
	t.Helper()
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	return &project{dir: dir, mgr: mgr, profile: &profile.Profile{
		Version:         profile.SupportedVersion,
		Name:            "synthetic",
		Command:         []string{"bash", "-c", script + "\necho done > finished; exec sleep 60"},
		Permissions:     profile.Permissions{Tools: []string{"cat", "sleep"}},
		SourcePath:      filepath.Join(dir, "kottos.profile.json"),
		ResolvedWorkdir: dir,
	}}
}

func (p *project) open(t *testing.T, policy *sandbox.Policy) (*Session, error) {
	t.Helper()
	res, err := p.mgr.Open(context.Background(), OpenOptions{Profile: p.profile, Policy: policy})
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _, _ = p.mgr.Close(res.Session.ID, "") })
	return &res.Session, nil
}

// run opens the project, waits for its script and returns the session.
func (p *project) run(t *testing.T, policy *sandbox.Policy) *Session {
	t.Helper()
	sess, err := p.open(t, policy)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if p.read("finished") != "" {
			return sess
		}
	}
	t.Fatalf("script did not finish: %s", readLogTail(sess.LogPath, 2000))
	return nil
}

func (p *project) read(name string) string {
	data, _ := os.ReadFile(filepath.Join(p.dir, name))
	return strings.TrimSpace(string(data))
}

// assertDenied expects a refusal that started and recorded nothing.
func (p *project) assertDenied(t *testing.T, policy *sandbox.Policy) {
	t.Helper()
	_, err := p.open(t, policy)
	if !errors.Is(err, sandbox.ErrDenied) {
		t.Fatalf("expected ErrDenied, got %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if p.read("finished") != "" {
		t.Fatal("the refused environment ran")
	}
	entries, err := os.ReadDir(filepath.Join(p.mgr.StateDir, "sessions"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("the refusal left %v", entries)
	}
}

func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "secret"), []byte("private"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func policyWith(change func(*sandbox.Policy)) *sandbox.Policy {
	p := &sandbox.Policy{Version: sandbox.PolicyVersion}
	change(p)
	return p
}

func TestProjectDirectoryIsWritable(t *testing.T) {
	p := newProject(t, "echo written > result")
	sess := p.run(t, nil)
	if got := p.read("result"); got != "written" {
		t.Fatalf("result = %q", got)
	}
	if _, err := p.mgr.Close(sess.ID, ""); err != nil {
		t.Fatal(err)
	}
	assertNoSessionProcess(t, sess.ID)
}

func TestPrivateDirectory(t *testing.T) {
	private := privateDir(t)
	script := fmt.Sprintf("cat %[1]s/secret > seen; echo x > %[1]s/created", private)

	t.Run("stays out of reach", func(t *testing.T) {
		p := newProject(t, script)
		p.run(t, nil)
		if got := p.read("seen"); got != "" {
			t.Fatalf("read a private file: %q", got)
		}
	})
	t.Run("stays out of reach through a symlink", func(t *testing.T) {
		p := newProject(t, "cat link/secret > seen")
		if err := os.Symlink(private, filepath.Join(p.dir, "link")); err != nil {
			t.Fatal(err)
		}
		p.run(t, nil)
		if got := p.read("seen"); got != "" {
			t.Fatalf("read a private file: %q", got)
		}
	})
	t.Run("request is refused", func(t *testing.T) {
		for _, access := range []string{"", profile.AccessWrite} {
			p := newProject(t, script)
			p.profile.Permissions.Files = []profile.FileAccess{{Path: private, Access: access}}
			p.assertDenied(t, nil)
		}
	})
	t.Run("request through a symlink is refused", func(t *testing.T) {
		p := newProject(t, script)
		if err := os.Symlink(private, filepath.Join(p.dir, "link")); err != nil {
			t.Fatal(err)
		}
		p.profile.Permissions.Files = []profile.FileAccess{{Path: "link"}}
		p.assertDenied(t, nil)
	})
	t.Run("workdir is refused", func(t *testing.T) {
		p := newProject(t, script)
		p.profile.ResolvedWorkdir = private
		p.assertDenied(t, nil)
	})

	readOnly := policyWith(func(p *sandbox.Policy) { p.Files = []profile.FileAccess{{Path: private}} })
	t.Run("write is refused under a read grant", func(t *testing.T) {
		p := newProject(t, script)
		p.profile.Permissions.Files = []profile.FileAccess{{Path: private, Access: profile.AccessWrite}}
		p.assertDenied(t, readOnly)
	})
	t.Run("read grant works and stays read-only", func(t *testing.T) {
		p := newProject(t, script)
		p.profile.Permissions.Files = []profile.FileAccess{{Path: private}}
		p.run(t, readOnly)
		if got := p.read("seen"); got != "private" {
			t.Fatalf("granted file was not readable: %q", got)
		}
		if _, err := os.Stat(filepath.Join(private, "created")); err == nil {
			t.Fatal("wrote to a read-only grant")
		}
	})
	t.Run("grant alone exposes nothing", func(t *testing.T) {
		p := newProject(t, script)
		p.run(t, readOnly)
		if got := p.read("seen"); got != "" {
			t.Fatalf("read a file that the profile did not request: %q", got)
		}
	})
}

func TestHomeAndSharedDirectoriesAreNotProjects(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, dir := range []string{home, filepath.Dir(home), os.TempDir(), "/"} {
		p := newProject(t, "")
		p.profile.SourcePath = filepath.Join(dir, "kottos.profile.json")
		p.profile.ResolvedWorkdir = dir
		p.assertDenied(t, nil)
	}
}

func TestContainerEngineSocketIsNeverGranted(t *testing.T) {
	// Unix socket paths are short, so avoid the long test directory.
	dir, err := os.MkdirTemp("/tmp", "kottos")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "docker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	t.Setenv("DOCKER_HOST", "unix://"+socket)

	everything := policyWith(func(p *sandbox.Policy) {
		p.Files = []profile.FileAccess{{Path: "/", Access: profile.AccessWrite}}
	})
	for _, path := range []string{socket, dir, "/run", "/"} {
		p := newProject(t, "")
		p.profile.Permissions.Files = []profile.FileAccess{{Path: path}}
		p.assertDenied(t, nil)
		p.assertDenied(t, everything)
	}

	p := newProject(t, "for s in /run/docker.sock /var/run/docker.sock "+socket+"; do [ -e $s ] && echo $s >> seen; done")
	p.run(t, nil)
	if got := p.read("seen"); got != "" {
		t.Fatalf("socket is visible: %s", got)
	}
}

func TestNetwork(t *testing.T) {
	// A service on the host's loopback stands for any address outside.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	script := fmt.Sprintf("(exec 3<>/dev/tcp/127.0.0.1/%d) && echo connected > host\n"+
		"(exec 3<>/dev/tcp/192.0.2.1/80) 2> outside",
		listener.Addr().(*net.TCPAddr).Port)

	t.Run("host is out of reach", func(t *testing.T) {
		p := newProject(t, script)
		p.run(t, nil)
		if p.read("host") != "" {
			t.Fatal("connected to a service on the host")
		}
		if got := p.read("outside"); !strings.Contains(got, "Network is unreachable") {
			t.Fatalf("expected no route out, got %q", got)
		}
	})
	t.Run("request is refused", func(t *testing.T) {
		p := newProject(t, script)
		p.profile.Permissions.Network = profile.NetworkHost
		p.assertDenied(t, nil)
	})
	t.Run("granted host network works", func(t *testing.T) {
		p := newProject(t, strings.Split(script, "\n")[0])
		p.profile.Permissions.Network = profile.NetworkHost
		p.run(t, policyWith(func(p *sandbox.Policy) { p.Network = profile.NetworkHost }))
		if p.read("host") != "connected" {
			t.Fatal("could not connect with a granted host network")
		}
	})
}

// The listener lives in the host network, so holding it would be a way out.
func TestHostListenerStaysOutOfReach(t *testing.T) {
	p := newProject(t, "sleep 30 & echo /proc/$! > other; for d in /proc/[0-9]*; do for f in $d/fd/*; do t=$(readlink $f) && echo $d $t >> fds; done; done; kill $!")
	p.profile.Permissions.Tools = append(p.profile.Permissions.Tools, "readlink", "sleep")
	p.run(t, nil)
	got := p.read("fds")
	if other := p.read("other"); other == "" || !strings.Contains(got, other+" ") {
		t.Fatalf("probe did not see other processes:\n%s", got)
	}
	if strings.Contains(got, "socket:") {
		t.Fatalf("a socket is within reach:\n%s", got)
	}
}

func TestGrantedHostNetworkServesEndpoint(t *testing.T) {
	bin := buildExampleBinary(t)
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := makeBinaryProfile(bin, "hello-app")
	p.Permissions.Network = profile.NetworkHost
	res, err := mgr.Open(context.Background(), OpenOptions{
		Profile: p,
		Policy:  policyWith(func(p *sandbox.Policy) { p.Network = profile.NetworkHost }),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close(res.Session.ID, "")
	resp, err := http.Get(res.Session.Endpoint + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if body, _ := io.ReadAll(resp.Body); !strings.Contains(string(body), res.Session.ID) {
		t.Fatalf("unexpected response: %s", body)
	}
}

func TestTools(t *testing.T) {
	t.Run("only declared tools are present", func(t *testing.T) {
		p := newProject(t, "for t in cat env; do command -v $t >> found; done")
		p.run(t, nil)
		if got := p.read("found"); got != "/usr/bin/cat" {
			t.Fatalf("found %q", got)
		}
	})

	toolDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(toolDir, "kottos-test-tool"), []byte("#!/usr/bin/bash\necho ran > tool\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", toolDir+":"+os.Getenv("PATH"))
	t.Run("tool outside /usr is refused", func(t *testing.T) {
		p := newProject(t, "")
		p.profile.Permissions.Tools = []string{"sleep", "kottos-test-tool"}
		p.assertDenied(t, nil)
	})
	t.Run("tool in an allowed directory runs", func(t *testing.T) {
		p := newProject(t, "kottos-test-tool")
		p.profile.Permissions.Tools = []string{"sleep", "kottos-test-tool"}
		p.run(t, policyWith(func(p *sandbox.Policy) { p.ToolDirs = []string{toolDir} }))
		if p.read("tool") != "ran" {
			t.Fatal("allowed tool did not run")
		}
	})
}

func TestCallerEnvironmentIsNotInherited(t *testing.T) {
	t.Setenv("SYNTHETIC_TOKEN", "private")
	p := newProject(t, "echo \"[$SYNTHETIC_TOKEN][$FROM_PROFILE]\" > env; cat /proc/1/environ > init-env")
	p.profile.Env = map[string]string{"FROM_PROFILE": "yes"}
	p.run(t, nil)
	if got := p.read("env"); got != "[][yes]" {
		t.Fatalf("env = %q", got)
	}
	if strings.Contains(p.read("init-env"), "SYNTHETIC_TOKEN") {
		t.Fatal("the caller's environment is readable")
	}
}

func TestResources(t *testing.T) {
	limits := policyWith(func(p *sandbox.Policy) {
		p.Resources = profile.Resources{MemoryMB: 256, CPUs: 1, Processes: 64}
	})
	t.Run("more than allowed is refused", func(t *testing.T) {
		for _, r := range []profile.Resources{{MemoryMB: 257}, {CPUs: 1.5}, {Processes: 65}} {
			p := newProject(t, "")
			p.profile.Permissions.Resources = r
			p.assertDenied(t, limits)
		}
	})
	t.Run("limits are enforced", func(t *testing.T) {
		p := newProject(t, "")
		p.profile.Permissions.Resources.MemoryMB = 128
		sess, err := p.open(t, limits)
		if errors.Is(err, sandbox.ErrUnavailable) {
			t.Skip(err)
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", sess.PID))
		if err != nil {
			t.Fatal(err)
		}
		group := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(strings.TrimSpace(string(data)), "0::"))
		for name, want := range map[string]string{
			"memory.max": "134217728", "memory.swap.max": "0", "cpu.max": "100000 100000", "pids.max": "64",
		} {
			got, err := os.ReadFile(filepath.Join(group, name))
			if err != nil || strings.TrimSpace(string(got)) != want {
				t.Errorf("%s = %q (%v), want %s", name, got, err, want)
			}
		}
	})
}

func TestProjectCannotReachPolicyOrState(t *testing.T) {
	p := newProject(t, "")
	policy := filepath.Join(p.dir, "policy.json")
	if err := os.WriteFile(policy, []byte(`{"version": 1, "network": "host"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := sandbox.LoadPolicy(policy)
	if err != nil {
		t.Fatal(err)
	}
	p.assertDenied(t, loaded)

	if p.mgr, err = NewManager(filepath.Join(p.dir, "state")); err != nil {
		t.Fatal(err)
	}
	p.assertDenied(t, nil)
}

func TestCloseEndsDetachedProcesses(t *testing.T) {
	p := newProject(t, "setsid bash -c 'trap \"\" TERM; while :; do sleep 1; done' &")
	p.profile.Permissions.Tools = append(p.profile.Permissions.Tools, "setsid")
	sess := p.run(t, nil)
	if _, err := p.mgr.Close(sess.ID, ""); err != nil {
		t.Fatal(err)
	}
	if isProcessGroupAlive(sess.PGID) {
		t.Fatal("process group is still alive")
	}
	assertNoSessionProcess(t, sess.ID)
}
