package cli

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// limitedRun starts a run under a policy of the host with these limits.
func (h *testHost) limitedRun(dir, limits string, args ...string) *hostRun {
	h.t.Helper()
	policy := h.write("limits.json", 0o600, `{"version": 1, "cache": {"min_free_percent": 1}, "run": %s}`, limits)
	return h.startRun(dir, append([]string{"--policy", policy}, args...)...)
}

func TestHostRunOneAtATime(t *testing.T) {
	h := newTestHost(t)
	project := h.project()
	h.write("project/large", 0o644, "%s", strings.Repeat("0123456789abcdef", 1<<20)) // does not fit into a pipe
	const one = `{"max_concurrent": 1}`

	first := h.limitedRun(project, one, "--request-id", "first", "sh", "-c", stubborn)
	first.waitFor("started")
	for _, args := range [][]string{{"--request-id", "second"}, {"--no-cache", "--request-id", "third"}} {
		began := time.Now()
		if got := h.limitedRun(project, one, append(args, "echo", "ran")...).end(); got.OK || got.Error.Code != "busy" {
			t.Errorf("a second run gives %+v", got)
		}
		if took := time.Since(began); took > 10*time.Second {
			t.Errorf("the refusal took %s", took)
		}
	}
	// A lost connection keeps the place, and repeating the first run needs none.
	h.killSSH(" run ")
	again := h.limitedRun(project, one, "--request-id", "first", "sh", "-c", stubborn)
	again.waitFor("started")
	if got := h.limitedRun(project, one, "--request-id", "second", "echo", "ran").end(); got.OK || got.Error.Code != "busy" {
		t.Errorf("after a lost connection another run gives %+v", got)
	}
	h.startRun(project, "--request-id", "first", "--cancel").end()
	for _, run := range []*hostRun{first, again} {
		if got := run.end(); got.OK || got.Error.Code != "canceled" {
			t.Errorf("the first run gives %+v", got)
		}
	}
	// A refused request ID has started nothing and can be used again.
	next := h.limitedRun(project, one, "--request-id", "second", "echo", "ran")
	if got := next.end(); !got.OK || !strings.Contains(next.output(), "ran") {
		t.Errorf("after the first run another gives %+v", got)
	}

	// Killing the owner frees the place as well.
	killed := h.limitedRun(project, one, "--request-id", "killed", "sh", "-c", stubborn)
	killed.waitFor("started")
	for _, pid := range h.runOwners() {
		_ = exec.Command("kill", "-9", strconv.Itoa(pid)).Run()
	}
	killed.end()
	if got := h.limitedRun(project, one, "echo", "ran").end(); !got.OK {
		t.Errorf("after a killed run another gives %+v", got)
	}
	h.expectNothingLeft()
}

func TestHostRunResources(t *testing.T) {
	h := newTestHost(t)
	project := h.project()
	// tail keeps a line without end in memory.
	hungry := h.limitedRun(project, `{"resources": {"memory_mb": 64}}`, "sh", "-c", "head -c 300M /dev/zero | tail -n 1 | wc -c")
	if got := hungry.end(); got.OK && strings.Contains(hungry.output(), "314572800") {
		t.Errorf("the command used more memory than allowed: %s", hungry.output())
	} else {
		t.Logf("%s%s", hungry.out.String(), hungry.output())
	}
	if got := h.limitedRun(project, `{"max_timeout_seconds": 1}`, "--timeout", "1h", "sleep", "60").end(); got.OK || got.Error.Code != "timeout" || !strings.Contains(got.Error.Message, "1s") {
		t.Errorf("a long run gives %+v", got.Error)
	}
	h.expectNothingLeft()
}

func TestHostSendLimits(t *testing.T) {
	h := newTestHost(t)
	project := h.project()
	origin := func(dir, address string) {
		t.Helper()
		_ = exec.Command("git", "-C", dir, "remote", "remove", "origin").Run()
		if out, err := exec.Command("git", "-C", dir, "remote", "add", "origin", address).CombinedOutput(); err != nil {
			t.Fatalf("git remote: %v\n%s", err, out)
		}
	}
	policy := func(host string) {
		h.write("config/kottos/policy.json", 0o600, `{"version": 1, "send": {"hosts": [%q], "projects": ["github.com/example/*"]}}`, host)
	}
	expect := func(what, code string, args ...string) {
		t.Helper()
		got := h.startRun(project, args...).end()
		if code == "" && !got.OK || code != "" && (got.OK || got.Error.Code != code) {
			t.Errorf("%s: got %+v, want %q", what, got, code)
		}
	}
	policy(hostName)
	expect("no origin", "permission_denied", "true")
	origin(project, "https://git.example.com/work/secret")
	expect("another project", "permission_denied", "true")
	h.mustFail("permission_denied", "snapshot", project, "--out", h.path("copy"))
	origin(project, "git@github.com:example/app.git")
	expect("an allowed project", "", "true")
	expect("a harmless variable", "", "--env", "CI=1", "true")
	expect("a secret by name", "permission_denied", "--env", "DEPLOY_TOKEN=x", "true")
	expect("a secret by value", "permission_denied", "--env", "URL=https://me:hunter2@example.com", "true")
	expect("a secret in the command", "permission_denied", "sh", "-c", "PASSWORD=hunter2 true")

	nested := h.write("project/vendor/inner/file", 0o644, "inner")
	nested = strings.TrimSuffix(nested, "/file")
	for _, args := range [][]string{{"init", "-q"}, {"remote", "add", "origin", "git@git.example.com:work/inner.git"}} {
		if out, err := exec.Command("git", append([]string{"-C", nested}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	expect("another project inside", "permission_denied", "true")
	origin(nested, "git@github.com:example/inner.git")
	expect("an allowed project inside", "", "true")
	policy("another-host")
	expect("another host", "permission_denied", "true")
	h.expectNothingLeft()
}
