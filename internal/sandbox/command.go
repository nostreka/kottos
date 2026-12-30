package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/nostreka/kottos/internal/profile"
)

const (
	// InitPath and StatusOption are arguments of bwrap by which the processes of
	// an environment can be told from those of earlier versions.
	InitPath     = "/run/kottos/init"
	StatusOption = "--json-status-fd"

	homePath = "/tmp/home"
)

// commandDirs hold executables. They are replaced with the tools of the plan.
var commandDirs = []string{"/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/games", "/bin", "/sbin"}

// systemFiles is the configuration that ordinary programs need to start.
var systemFiles = []string{
	"/etc/alternatives", "/etc/ca-certificates", "/etc/crypto-policies", "/etc/group", "/etc/hosts",
	"/etc/ld.so.cache", "/etc/localtime", "/etc/nsswitch.conf", "/etc/passwd", "/etc/pki", "/etc/ssl",
}

// Environment is a started plan.
type Environment struct {
	// PID of the process that supervises the environment on the host.
	PID int
	// Started is closed when the command of the profile runs, or never will.
	Started <-chan struct{}
	// Ended receives a value when the command has ended, and again when the
	// whole environment has. Processes that the command left behind keep the
	// environment running if it exited with 0. Then it is closed.
	Ended <-chan error
}

// Start runs the plan and closes listener in this process. In the private
// network the environment serves its own loopback port, and connections accepted
// on listener are forwarded there. owner is an environment entry that identifies
// the processes of this session from outside.
func (plan *Plan) Start(env []string, owner string, listener *net.TCPListener, log *os.File) (*Environment, error) {
	defer listener.Close()

	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		return nil, fmt.Errorf("%w: bubblewrap (bwrap) is required on Linux: %v", ErrUnavailable, err)
	}
	command := []string{bwrap}
	hostEnv := []string{owner}
	if plan.resources != (profile.Resources{}) {
		prefix, err := resourceCommand(plan.resources)
		if err != nil {
			return nil, err
		}
		command = append(prefix, command...)
		for _, name := range []string{"XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"} {
			if value, ok := os.LookupEnv(name); ok {
				hostEnv = append(hostEnv, name+"="+value)
			}
		}
	}
	self, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("%w: locate kottos: %v", ErrUnavailable, err)
	}

	config := initConfig{
		Command:       plan.command,
		RedactSecrets: plan.redactSecrets,
	}
	if !plan.hostNetwork {
		config.ForwardPort = listener.Addr().(*net.TCPAddr).Port
	}
	if !plan.deadline.IsZero() {
		config.DeadlineUnixNano = plan.deadline.UnixNano()
	}
	configJSON, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}

	// The arguments travel over a pipe: they stay out of process listings and
	// systemd-run cannot expand variables in them.
	args := strings.Join(plan.bwrapArgs(self, env), "\x00") + "\x00"
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Env = hostEnv
	cmd.Dir = "/"
	cmd.Stdout = log
	cmd.Stderr = log
	// A new session also detaches the environment from the caller's terminal.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	for _, data := range [][]byte{[]byte(args), configJSON} {
		r, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		defer r.Close()
		go func() {
			_, _ = w.Write(data)
			_ = w.Close()
		}()
		cmd.ExtraFiles = append(cmd.ExtraFiles, r)
	}
	progressR, progressW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer progressW.Close()
	statusR, statusW, err := os.Pipe()
	if err != nil {
		_ = progressR.Close()
		return nil, err
	}
	defer statusW.Close()
	cmd.ExtraFiles = append(cmd.ExtraFiles, progressW, statusR)
	if !plan.hostNetwork {
		file, err := listener.File()
		if err != nil {
			_ = progressR.Close()
			_ = statusR.Close()
			return nil, err
		}
		defer file.Close()
		cmd.ExtraFiles = append(cmd.ExtraFiles, file)
	} else {
		// The environment binds the port itself.
		_ = listener.Close()
	}
	// bwrap closes the descriptor for its status before it runs anything.
	command = append(command, "--args", "3", StatusOption, strconv.Itoa(3+len(cmd.ExtraFiles)), "--", InitPath, initArg)
	cmd.Args = command
	cmd.ExtraFiles = append(cmd.ExtraFiles, statusW)
	if err := cmd.Start(); err != nil {
		_ = progressR.Close()
		_ = statusR.Close()
		return nil, err
	}
	started, ended := make(chan struct{}), make(chan error, 2)
	progressDone := make(chan struct{})
	go func() {
		defer close(progressDone)
		defer progressR.Close()
		_, err := progressR.Read(make([]byte, 1))
		close(started)
		if err == nil {
			if _, err = progressR.Read(make([]byte, 1)); err == nil {
				ended <- nil
			}
		}
	}()
	go func() {
		err := cmd.Wait()
		// Until now, so that bwrap could still write the exit status.
		_ = statusR.Close()
		<-progressDone
		ended <- err
		close(ended)
	}()
	return &Environment{PID: cmd.Process.Pid, Started: started, Ended: ended}, nil
}

func (plan *Plan) bwrapArgs(self string, env []string) []string {
	args := []string{
		"--unshare-user", "--unshare-pid", "--as-pid-1", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup-try",
		"--cap-drop", "ALL", "--clearenv",
		"--ro-bind", "/usr", "/usr",
		"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", homePath,
	}
	if !plan.hostNetwork {
		args = append(args, "--unshare-net")
	}
	for _, dir := range []string{"/lib", "/lib32", "/lib64", "/libx32", "/bin", "/sbin"} {
		info, err := os.Lstat(dir)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink == 0 {
			if !slices.Contains(commandDirs, dir) {
				args = append(args, "--ro-bind", dir, dir)
			}
		} else if target, err := os.Readlink(dir); err == nil {
			args = append(args, "--symlink", target, dir)
		}
	}
	var hidden []string
	for _, dir := range commandDirs {
		if info, err := os.Lstat(dir); err == nil && info.IsDir() {
			args = append(args, "--tmpfs", dir)
			hidden = append(hidden, dir)
		}
	}
	files := systemFiles
	if plan.hostNetwork {
		files = append(slices.Clone(files), "/etc/resolv.conf")
	}
	for _, path := range files {
		args = append(args, "--ro-bind-try", path, path)
	}

	for _, m := range plan.mounts {
		option := "--ro-bind"
		if m.write {
			option = "--bind"
		}
		args = append(args, option, m.path, m.path)
	}

	placed := map[string]bool{}
	for _, t := range plan.tools {
		if inCommandDir(t.target) && !placed[t.target] {
			args = append(args, "--ro-bind", t.target, t.target)
			placed[t.target] = true
		}
	}
	for _, t := range plan.tools {
		path := filepath.Join("/usr/bin", t.name)
		if t.name != "" && !placed[path] {
			args = append(args, "--symlink", t.target, path)
			placed[path] = true
		}
	}

	args = append(args, "--ro-bind", self, InitPath)
	for _, dir := range append(hidden, "/") {
		args = append(args, "--remount-ro", dir)
	}
	for _, entry := range append([]string{"PATH=/usr/bin", "HOME=" + homePath, "TMPDIR=/tmp", "LANG=C.UTF-8"}, env...) {
		name, value, _ := strings.Cut(entry, "=")
		args = append(args, "--setenv", name, value)
	}
	return append(args, "--chdir", plan.workdir)
}

// resourceCommand puts the environment in a transient cgroup of the user's
// systemd instance, which counts all its processes together.
func resourceCommand(r profile.Resources) ([]string, error) {
	systemdRun, err := exec.LookPath("systemd-run")
	if err != nil {
		return nil, fmt.Errorf("%w: resource limits need systemd-run: %v", ErrUnavailable, err)
	}
	uid := os.Getuid()
	// systemd ignores limits for controllers that it does not manage.
	path := fmt.Sprintf("/sys/fs/cgroup/user.slice/user-%d.slice/user@%d.service/cgroup.controllers", uid, uid)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: resource limits need a systemd user session: %v", ErrUnavailable, err)
	}
	controllers := strings.Fields(string(data))

	command := []string{systemdRun, "--user", "--scope", "--quiet", "--collect"}
	var missing []error
	add := func(controller string, properties ...string) {
		if !slices.Contains(controllers, controller) {
			missing = append(missing, fmt.Errorf("the %s controller is not delegated to the user session", controller))
		}
		for _, property := range properties {
			command = append(command, "--property", property)
		}
	}
	if r.MemoryMB > 0 {
		add("memory", fmt.Sprintf("MemoryMax=%dM", r.MemoryMB), "MemorySwapMax=0")
	}
	if r.CPUs > 0 {
		add("cpu", "CPUQuota="+strconv.Itoa(max(1, int(r.CPUs*100)))+"%")
	}
	if r.Processes > 0 {
		add("pids", fmt.Sprintf("TasksMax=%d", r.Processes))
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, errors.Join(missing...))
	}
	return append(command, "--"), nil
}

func inCommandDir(path string) bool {
	return slices.Contains(commandDirs, filepath.Dir(path))
}
