package remote

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestQuoteSurvivesShells(t *testing.T) {
	args := []string{
		"plain", "", " ", "two words", "it's", `back\slash`, `\\'\'`, `trailing\`, "$HOME `id` $(id)", `"double"`,
		"; rm -rf /", "*?[a]{b,c}", "~root", "line\nbreak", "tab\t", "#comment", "!!", "%n", "--flag=-x", "zażółć", "a&b|c>d<e",
	}
	line, err := Quote(args)
	if err != nil {
		t.Fatal(err)
	}
	for _, shell := range []string{"sh", "bash", "dash", "zsh", "fish"} {
		path, err := exec.LookPath(shell)
		if err != nil {
			continue
		}
		cmd := exec.Command(path, "-c", `printf '%s\0' `+line)
		cmd.Env = append(os.Environ(), "HOME="+t.TempDir())
		out, err := cmd.Output()
		if err != nil {
			t.Errorf("%s: %v", shell, err)
			continue
		}
		if got := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00"); !slices.Equal(got, args) {
			t.Errorf("%s changed the arguments:\n%q\n%q", shell, got, args)
		}
	}
	if _, err := Quote([]string{"a\x00b"}); err == nil {
		t.Error("a NUL byte was accepted")
	}
}

func TestValidateHost(t *testing.T) {
	for _, host := range []string{"build-host", "user@build-host", "10.0.0.1", "ssh://user@host:2222", "::1", "user@fe80::1%eth0", "my_alias"} {
		if err := ValidateHost(host); err != nil {
			t.Errorf("%q: %v", host, err)
		}
	}
	for _, host := range []string{
		"", "-oProxyCommand=id", "--", "user@-oProxyCommand=id", "ssh://-oProxyCommand=id", "a b", "a;id", "$(id)", "a`id`",
		"a'b", `a"b`, "a\nb", "a\x00b", "user@", "a|b", "a&b",
	} {
		if err := ValidateHost(host); !errors.Is(err, ErrInvalidHost) {
			t.Errorf("%q was accepted: %v", host, err)
		}
	}
}

func TestPackAndUnpackKeepTheTree(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	long := strings.Repeat("long-name-", 20)
	for name, perm := range map[string]os.FileMode{"run.sh": 0o755, "sub/secret": 0o600, "sub/" + long: 0o644} {
		path := filepath.Join(src, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(name), perm); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, perm); err != nil { // Whatever the umask.
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../run.sh", filepath.Join(src, "sub", "link")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(src, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(src, "sub"), 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(filepath.Join(src, "sub"), 0o755)
		_ = os.Chmod(filepath.Join(dst, "tree", "sub"), 0o755)
	})

	ctx := context.Background()
	var buf bytes.Buffer
	if err := Pack(ctx, &buf, []Item{{Name: "tree", Path: src}}); err == nil {
		t.Fatal("a named pipe was sent")
	}
	buf.Reset()
	if err := Pack(ctx, &buf, []Item{{Name: "tree", Path: src, SkipSpecial: true}}); err != nil {
		t.Fatal(err)
	}
	buf.WriteString("c") // What follows the archive must stay in the stream.
	if err := Unpack(ctx, &buf, dst, true); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "c" {
		t.Fatalf("the archive reader took what follows, left %q", buf.String())
	}
	for name, perm := range map[string]os.FileMode{"run.sh": 0o755, "sub/secret": 0o600, "sub/" + long: 0o644, "sub/link": 0o755} {
		path := filepath.Join(dst, "tree", name)
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != perm {
			t.Errorf("%s: %v, %v", name, info, err)
		}
	}
	if link, err := os.Readlink(filepath.Join(dst, "tree", "sub", "link")); err != nil || link != "../run.sh" {
		t.Errorf("link: %q, %v", link, err)
	}
	if info, err := os.Stat(filepath.Join(dst, "tree", "sub")); err != nil || info.Mode().Perm() != 0o555 {
		t.Errorf("directory: %v, %v", info, err)
	}
}

func TestUnpackStaysInside(t *testing.T) {
	outside := t.TempDir()
	reg := func(name string) tar.Header { return tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644} }
	link := func(name, target string) tar.Header {
		return tar.Header{Name: name, Linkname: target, Typeflag: tar.TypeSymlink}
	}
	for what, c := range map[string]struct {
		links   bool
		headers []tar.Header
	}{
		"parent":           {true, []tar.Header{reg("../evil")}},
		"nested parent":    {true, []tar.Header{reg("a/../../evil")}},
		"absolute":         {true, []tar.Header{reg(outside + "/evil")}},
		"through a link":   {true, []tar.Header{link("a", outside), reg("a/evil")}},
		"over a file":      {true, []tar.Header{reg("a"), reg("a")}},
		"over a link":      {true, []tar.Header{link("a", outside+"/evil"), reg("a")}},
		"hard link":        {true, []tar.Header{{Name: "a", Linkname: "/etc/passwd", Typeflag: tar.TypeLink}}},
		"device":           {true, []tar.Header{{Name: "a", Typeflag: tar.TypeChar}}},
		"unexpected link":  {false, []tar.Header{link("a", outside)}},
		"the directory":    {true, []tar.Header{{Name: "./", Typeflag: tar.TypeDir, Mode: 0o777}}},
		"cut off transfer": {true, nil},
	} {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, h := range c.headers {
			if err := tw.WriteHeader(&h); err != nil {
				t.Fatal(err)
			}
		}
		if what == "cut off transfer" {
			_ = tw.WriteHeader(&tar.Header{Name: "a", Typeflag: tar.TypeReg, Size: 100})
			_, _ = tw.Write([]byte("short"))
		} else if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := Unpack(context.Background(), &buf, t.TempDir(), c.links); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	if left, _ := os.ReadDir(outside); len(left) != 0 {
		t.Fatalf("written outside: %v", left)
	}
}

func TestTunnelsNeverTouchOtherProcesses(t *testing.T) {
	other := exec.Command("sleep", "60")
	other.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Process.Kill(); _ = other.Wait() }()

	// A record from before a restart, whose PID belongs to somebody else now.
	tunnels := Tunnels{Dir: t.TempDir()}
	for _, ticks := range []string{"0", "1"} {
		record := `{"session":"ses_ab","port":1234,"ssh":{"pid":` + strconv.Itoa(other.Process.Pid) + `,"boot_id":"x","start_ticks":` + ticks + `}}`
		if err := os.WriteFile(tunnels.path("ses_ab"), []byte(record), 0o600); err != nil {
			t.Fatal(err)
		}
		if tunnels.Alive("ses_ab") {
			t.Fatal("somebody else's process passes for a tunnel")
		}
		if err := tunnels.Close(context.Background(), "ses_ab"); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(tunnels.path("ses_ab")); !os.IsNotExist(err) {
			t.Fatalf("the stale record stayed: %v", err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if err := other.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("the other process is gone: %v", err)
	}
	if err := tunnels.Open(context.Background(), "host", "../ses_ab", 1234, nil, false); err == nil {
		t.Fatal("a session ID with a path was accepted")
	}
}
