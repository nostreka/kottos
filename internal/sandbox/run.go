package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nostreka/kottos/internal/profile"
)

const (
	runArg = "__sandbox-run"
	// runResultFD is where the supervisor of a command writes its result.
	runResultFD = 3
)

var (
	// ErrToolMismatch means that a command of Run.SameOutput printed something else.
	ErrToolMismatch = errors.New("tools differ")
	// ErrRunFailed means that there is no exit code, because the command could
	// not be started or something else ended it.
	ErrRunFailed = errors.New("the command did not finish")
	// ErrRunTimeout means that the command was stopped at its time limit.
	ErrRunTimeout = errors.New("the command was stopped at its time limit")
)

// Run is a trusted command that works on a copy of somebody's files with the
// tools, the system files and the network of this machine. The home directory,
// /run and everything else outside the copy stay out of reach.
type Run struct {
	Command []string
	// Tree is the copy. The command sees it at Path, where the files come from.
	Tree string
	Path string
	// Dir is the working directory, relative to Path.
	Dir string
	// Scratch is an empty directory on disk for /tmp and the home directory.
	Scratch string
	// Cache becomes ~/.cache. Without one, nothing stays for later runs.
	Cache string
	// Env holds additional variables.
	Env map[string]string
	// SameOutput maps commands to what they have to print before Command runs.
	SameOutput []Output
	// ToolDirs are made readable, besides the directories of the system.
	ToolDirs []string
	// Resources are limits for all processes together.
	Resources profile.Resources
}

// Output is what a command prints, such as the version of a tool.
type Output struct {
	Command []string `json:"command"`
	Output  string   `json:"output"`
}

// RunResult describes a finished command.
type RunResult struct {
	ExitCode   int   `json:"exit_code"`
	DurationMS int64 `json:"duration_ms"`
	// CPUMS and MemoryPeakBytes cover all processes of the command together.
	CPUMS           int64 `json:"cpu_ms"`
	MemoryPeakBytes int64 `json:"memory_peak_bytes,omitempty"`
}

// runConfig travels to the supervisor, which runs in the cgroup of the command.
type runConfig struct {
	Bwrap      string   `json:"bwrap"`
	Args       []string `json:"args"`
	Command    []string `json:"command"`
	SameOutput []Output `json:"same_output,omitempty"`
}

type runReport struct {
	RunResult
	Mismatch string `json:"mismatch,omitempty"`
	Error    string `json:"error,omitempty"`
}

var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ValidEnvName reports whether a shell could set a variable with this name.
func ValidEnvName(name string) bool { return envNameRe.MatchString(name) }

// systemDirs hold what programs of the machine need. /usr includes /usr/local.
var systemDirs = []string{"/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/opt", "/nix", "/sys"}

// Execute runs the command in a systemd scope of its own and returns when all its
// processes are gone. When ctx ends, they get SIGTERM and StopGrace to finish.
// They also end when this process is killed.
func (r *Run) Execute(ctx context.Context, stdout, stderr io.Writer) (*RunResult, error) {
	args, err := r.bwrapArgs()
	if err != nil {
		return nil, err
	}
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		return nil, fmt.Errorf("%w: bubblewrap (bwrap) is required on Linux: %v", ErrUnavailable, err)
	}
	command, err := resourceCommand(r.Resources)
	if err != nil {
		return nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("%w: locate kottos: %v", ErrUnavailable, err)
	}
	config, err := json.Marshal(runConfig{Bwrap: bwrap, Args: args, Command: r.Command, SameOutput: r.SameOutput})
	if err != nil {
		return nil, err
	}

	cmd := exec.Command(command[0], append(command[1:], self, runArg)...)
	// Without PAM an SSH server does not tell where the user session is.
	runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
	if runtimeDir == "" {
		runtimeDir = fmt.Sprintf("/run/user/%d", os.Getuid())
	}
	cmd.Env = []string{"XDG_RUNTIME_DIR=" + runtimeDir}
	if bus, ok := os.LookupEnv("DBUS_SESSION_BUS_ADDRESS"); ok {
		cmd.Env = append(cmd.Env, "DBUS_SESSION_BUS_ADDRESS="+bus)
	}
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = stdout, stderr
	// Ctrl-C in a terminal reaches only this process, which then stops the rest.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	// The configuration holds variables that must not show in process listings.
	// Afterwards this pipe stays open as long as the command may run.
	control, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	resultR, resultW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer resultR.Close()
	cmd.ExtraFiles = []*os.File{resultW}
	err = cmd.Start()
	_ = resultW.Close()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	go func() { _, _ = control.Write(append(config, '\n')) }()
	stop := context.AfterFunc(ctx, func() { _ = control.Close() })
	defer stop()

	data, _ := io.ReadAll(resultR)
	waitErr := cmd.Wait()
	var report runReport
	parseErr := json.Unmarshal(data, &report)
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case parseErr != nil:
		return nil, fmt.Errorf("%w: its supervisor ended first (%v)", ErrRunFailed, waitErr)
	case report.Mismatch != "":
		return nil, fmt.Errorf("%w: %s", ErrToolMismatch, report.Mismatch)
	case report.Error != "":
		return nil, fmt.Errorf("%w: %s", ErrRunFailed, report.Error)
	}
	return &report.RunResult, nil
}

func (r *Run) bwrapArgs() ([]string, error) {
	if len(r.Command) == 0 || r.Command[0] == "" || r.Command[0][0] == '-' {
		return nil, fmt.Errorf("%w: expected a command", ErrDenied)
	}
	if !filepath.IsAbs(r.Path) || filepath.Clean(r.Path) != r.Path || r.Dir != "." && !filepath.IsLocal(r.Dir) {
		return nil, fmt.Errorf("%w: unexpected path %q or directory %q", ErrDenied, r.Path, r.Dir)
	}
	for _, dir := range append([]string{"/proc", "/dev"}, systemDirs...) {
		if within(r.Path, dir) || within(dir, r.Path) {
			return nil, fmt.Errorf("%w: files from %s would hide system files", ErrDenied, r.Path)
		}
	}
	args := []string{
		"--unshare-user", "--unshare-pid", "--unshare-ipc", "--die-with-parent",
		"--cap-drop", "ALL", "--clearenv",
	}
	for _, dir := range systemDirs {
		info, err := os.Lstat(dir)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(dir)
			if err != nil {
				return nil, err
			}
			args = append(args, "--symlink", target, dir)
			continue
		}
		args = append(args, "--ro-bind", dir, dir)
	}
	// Often a link to a file in /run.
	if path, err := realPath("/etc/resolv.conf"); err == nil && !within(path, "/etc") {
		args = append(args, "--ro-bind", path, path)
	}
	// Builds can write more to temporary files than fits into memory.
	if err := os.Mkdir(filepath.Join(r.Scratch, filepath.Base(homePath)), 0o700); err != nil {
		return nil, err
	}
	args = append(args, "--proc", "/proc", "--dev", "/dev", "--bind", r.Scratch, "/tmp")
	for _, dir := range r.ToolDirs {
		real, err := realPath(dir)
		if err == nil {
			err = checkNeverGranted(real)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: tool directory %s: %v", ErrDenied, dir, err)
		}
		args = append(args, "--ro-bind", real, real)
	}
	cache := filepath.Join(homePath, ".cache")
	if r.Cache != "" {
		args = append(args, "--bind", r.Cache, cache)
		cargo, err := r.cargoArgs()
		if err != nil {
			return nil, err
		}
		args = append(args, cargo...)
	}
	args = append(args, "--bind", r.Tree, r.Path, "--chdir", filepath.Join(r.Path, r.Dir))

	env := map[string]string{"PATH": os.Getenv("PATH"), "HOME": homePath, "TMPDIR": "/tmp", "LANG": "C.UTF-8"}
	// Most tools use ~/.cache anyway. These keep their downloads elsewhere.
	for name, dir := range map[string]string{
		"GOMODCACHE": "go-mod", "npm_config_cache": "npm",
		"pnpm_config_store_dir": "pnpm-store", "BUN_INSTALL_CACHE_DIR": "bun",
	} {
		env[name] = filepath.Join(cache, dir)
	}
	if u, err := user.Current(); err == nil {
		env["USER"], env["LOGNAME"] = u.Username, u.Username
	}
	for name, value := range r.Env {
		env[name] = value
	}
	for name, value := range env {
		if !ValidEnvName(name) || strings.ContainsRune(value, 0) {
			return nil, fmt.Errorf("%w: invalid variable %q", ErrDenied, name)
		}
		args = append(args, "--setenv", name, value)
	}
	return args, nil
}

// cargoArgs keeps the downloads of Cargo in the cache. The rest of ~/.cargo holds
// credentials and settings, which must not reach later runs. Runs at the same
// time also need the same lock files.
func (r *Run) cargoArgs() ([]string, error) {
	var args []string
	bind := func(name string) {
		args = append(args, "--bind", filepath.Join(r.Cache, "cargo", name), filepath.Join(homePath, ".cargo", name))
	}
	for _, name := range []string{"registry", "git"} {
		if err := os.MkdirAll(filepath.Join(r.Cache, "cargo", name), 0o700); err != nil {
			return nil, err
		}
		bind(name)
	}
	for _, name := range []string{".package-cache", ".package-cache-mutate"} {
		file, err := os.OpenFile(filepath.Join(r.Cache, "cargo", name), os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, err
		}
		_ = file.Close()
		bind(name)
	}
	return args, nil
}

// superviseRun is the process that Run.Execute puts into the new scope. It stays
// outside the sandbox and is the last one in the scope, so it can count what all
// the others have used.
func superviseRun() int {
	syscall.CloseOnExec(runResultFD)
	signal.Notify(make(chan os.Signal, 1), syscall.SIGINT, syscall.SIGHUP, syscall.SIGTERM)
	var report runReport
	if err := report.run(); err != nil {
		report.Error = err.Error()
	}
	if err := json.NewEncoder(os.NewFile(runResultFD, "result")).Encode(report); err != nil {
		return 1
	}
	return 0
}

func (report *runReport) run() error {
	var config runConfig
	if err := json.NewDecoder(os.Stdin).Decode(&config); err != nil {
		return fmt.Errorf("read configuration: %w", err)
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		_, _ = io.Copy(io.Discard, os.Stdin)
	}()
	group, err := ownCgroup()
	if err != nil {
		return err
	}
	for _, want := range config.SameOutput {
		var out, messages bytes.Buffer
		code, err := group.run(config, want.Command, stopped, &out, &messages)
		if err != nil {
			return fmt.Errorf("%w: %s", err, bytes.TrimSpace(messages.Bytes()))
		}
		if got := strings.TrimSpace(out.String()); code != 0 || got != want.Output {
			report.Mismatch = fmt.Sprintf("`%s` prints %q here and %q there", strings.Join(want.Command, " "), want.Output, got)
			if code != 0 {
				report.Mismatch += fmt.Sprintf(" (exit status %d: %s)", code, bytes.TrimSpace(messages.Bytes()))
			}
			return nil
		}
	}
	started := time.Now()
	report.ExitCode, err = group.run(config, config.Command, stopped, os.Stdout, os.Stderr)
	report.DurationMS = time.Since(started).Milliseconds()
	report.CPUMS = group.stat("cpu.stat", "usage_usec") / 1000
	report.MemoryPeakBytes = group.stat("memory.peak", "")
	return err
}

// cgroup is the directory of a control group.
type cgroup string

func ownCgroup() (cgroup, error) {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}
	path, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "0::")
	if !ok || !strings.HasSuffix(path, ".scope") {
		return "", errors.New("expected a systemd scope with cgroup v2")
	}
	return cgroup(filepath.Join("/sys/fs/cgroup", path)), nil
}

// run runs one command in the sandbox and waits until nothing of it is left.
func (g cgroup) run(config runConfig, command []string, stopped <-chan struct{}, stdout, stderr io.Writer) (int, error) {
	argsR, argsW, err := os.Pipe()
	if err != nil {
		return 0, err
	}
	defer argsR.Close()
	statusR, statusW, err := os.Pipe()
	if err != nil {
		_ = argsW.Close()
		return 0, err
	}
	defer statusR.Close()
	// The shell reports a missing program like any other shell, with 127.
	argv := append([]string{"--args", "3", StatusOption, "4", "--", "/bin/sh", "-c", `exec "$@"`, "sh"}, command...)
	cmd := exec.Command(config.Bwrap, argv...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.ExtraFiles = []*os.File{argsR, statusW}
	err = cmd.Start()
	_ = statusW.Close()
	if err != nil {
		_ = argsW.Close()
		return 0, err
	}
	go func() {
		_, _ = io.WriteString(argsW, strings.Join(config.Args, "\x00")+"\x00")
		_ = argsW.Close()
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = cmd.Wait()
	}()
	select {
	case <-done:
	case <-stopped:
		g.signal(syscall.SIGTERM, cmd.Process.Pid)
		select {
		case <-done:
		case <-time.After(StopGrace):
		}
		_ = cmd.Process.Kill()
		<-done
	}
	// The processes of a killed sandbox need a moment to disappear.
	for deadline := time.Now().Add(StopGrace); g.signal(syscall.SIGKILL) > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			return 0, errors.New("processes of the command cannot be stopped")
		}
	}

	code := -1
	for dec := json.NewDecoder(statusR); ; {
		var status struct {
			ExitCode *int `json:"exit-code"`
		}
		if dec.Decode(&status) != nil {
			break
		}
		if status.ExitCode != nil {
			code = *status.ExitCode
		}
	}
	if code < 0 {
		return 0, errors.New("the sandbox failed or was killed, for example for using too much memory")
	}
	return code, nil
}

// signal sends sig to all processes in the group except this one and those in
// spare, and returns their number.
func (g cgroup) signal(sig syscall.Signal, spare ...int) int {
	data, _ := os.ReadFile(filepath.Join(string(g), "cgroup.procs"))
	count := 0
	for _, field := range strings.Fields(string(data)) {
		pid, err := strconv.Atoi(field)
		if err != nil || pid <= 0 || pid == os.Getpid() || slices.Contains(spare, pid) {
			continue
		}
		count++
		_ = syscall.Kill(pid, sig)
	}
	return count
}

// stat reads a number from a file of the group, or 0 when there is none.
func (g cgroup) stat(file, key string) int64 {
	data, _ := os.ReadFile(filepath.Join(string(g), file))
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, key); ok {
			n, _ := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
			return n
		}
	}
	return 0
}
