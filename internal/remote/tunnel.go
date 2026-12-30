package remote

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nostreka/kottos/internal/session"
	"golang.org/x/sys/unix"
)

// TunnelReady is what `wait` prints on the host once it watches the session.
const TunnelReady = "kottos-tunnel-ready"

// Tunnels keeps one ssh process per remote session, which forwards the port of
// its endpoint. The process also runs `wait` on the host and therefore exits
// when the session ends, whoever ends it.
type Tunnels struct {
	// Dir holds a record of each process.
	Dir string
}

type tunnel struct {
	Session string          `json:"session"`
	Host    string          `json:"host"`
	Port    int             `json:"port"`
	SSH     session.Process `json:"ssh"`
}

// The ID comes from the host and names a local file.
var sessionIDRe = regexp.MustCompile(`^ses_[0-9a-f]{1,64}$`)

func (t Tunnels) path(sessionID string) string {
	return filepath.Join(t.Dir, sessionID+".json")
}

func (t Tunnels) load(sessionID string) (tunnel, bool) {
	var rec tunnel
	if !sessionIDRe.MatchString(sessionID) {
		return rec, false
	}
	data, err := os.ReadFile(t.path(sessionID))
	return rec, err == nil && json.Unmarshal(data, &rec) == nil && rec.Session == sessionID && rec.SSH.Alive()
}

// Alive reports whether the ssh process of a session runs.
func (t Tunnels) Alive(sessionID string) bool {
	_, ok := t.load(sessionID)
	return ok
}

// Open forwards 127.0.0.1:port to the same address on host. It keeps a tunnel
// that is already there unless replace is set. waitArgs is the command that
// runs on the host as long as the session does.
func (t Tunnels) Open(ctx context.Context, host, sessionID string, port int, waitArgs []string, replace bool) error {
	if !sessionIDRe.MatchString(sessionID) || port < 1 || port > 65535 {
		return fmt.Errorf("%w: unexpected session %q on port %d", ErrUnavailable, sessionID, port)
	}
	unlock, err := t.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	if old, ok := t.load(sessionID); ok {
		if !replace && old.Port == port {
			return nil
		}
		old.SSH.Terminate(3 * time.Second)
	}
	if !portFree(port) {
		return fmt.Errorf("%w: another program uses 127.0.0.1:%d", ErrPortUnavailable, port)
	}

	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	cmd, err := sshCommand(host, []string{
		"-o", "ControlPath=none", "-o", "ExitOnForwardFailure=yes", "-o", "LogLevel=INFO",
		"-L", address + ":" + address,
	}, waitArgs)
	if err != nil {
		return err
	}
	// ssh outlives this process, so its output goes to a file without a name.
	log, err := os.CreateTemp(t.Dir, "ssh-*.log")
	if err != nil {
		return err
	}
	defer log.Close()
	if err := os.Remove(log.Name()); err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	began := time.Now()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%w: %v", ErrConnection, err)
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	rec := tunnel{Session: sessionID, Host: host, Port: port, SSH: session.IdentifyProcess(cmd.Process.Pid)}
	data, err := json.Marshal(rec)
	if err == nil {
		err = os.WriteFile(t.path(sessionID), data, 0o600)
	}
	if err == nil {
		err = waitReady(ctx, cmd, exited, log, port)
	}
	if err == nil {
		err = checkForwarding(port, time.Since(began), log)
	}
	if err != nil {
		rec.SSH.Terminate(3 * time.Second)
		<-exited
		_ = os.Remove(t.path(sessionID))
	}
	return err
}

func waitReady(ctx context.Context, cmd *exec.Cmd, exited <-chan struct{}, log *os.File, port int) error {
	timeout := time.After(time.Minute)
	for {
		over := false
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout:
			return fmt.Errorf("%w: the tunnel was not ready in time: %s", ErrConnection, shorten(readLog(log)))
		case <-exited:
			over = true
		case <-time.After(20 * time.Millisecond):
		}
		out := readLog(log)
		switch {
		case !over && strings.Contains(out, TunnelReady):
			return nil
		case over && !portFree(port):
			return fmt.Errorf("%w: another program uses 127.0.0.1:%d", ErrPortUnavailable, port)
		case over:
			return fmt.Errorf("%w: the tunnel closed (%v): %s", ErrConnection, cmd.ProcessState, shorten(out))
		}
	}
}

// checkForwarding finds out whether the SSH server forwards the port at all. It
// reports a refusal within a round trip, and setting up took several of them.
func checkForwarding(port int, setup time.Duration, log *os.File) error {
	conn, err := net.Dial("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrConnection, err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(min(setup, 2*time.Second)))
	if _, err := conn.Read(make([]byte, 1)); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		if strings.Contains(readLog(log), "administratively prohibited") {
			return fmt.Errorf("%w: allow local TCP forwarding to 127.0.0.1 for this account (AllowTcpForwarding, PermitOpen)", ErrForwardingRefused)
		}
	}
	return nil
}

func readLog(log *os.File) string {
	data, _ := io.ReadAll(io.NewSectionReader(log, 0, 1<<20))
	return string(data)
}

func portFree(port int) bool {
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return false
	}
	_ = l.Close()
	return true
}

// Close stops the tunnel of a session, if there is one.
func (t Tunnels) Close(ctx context.Context, sessionID string) error {
	if _, err := os.Stat(t.Dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	unlock, err := t.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if rec, ok := t.load(sessionID); ok {
		rec.SSH.Terminate(3 * time.Second)
		return os.Remove(t.path(sessionID))
	}
	return nil
}

// lock serializes changes of tunnels and removes records of processes that are
// gone.
func (t Tunnels) lock(ctx context.Context) (unlock func(), err error) {
	if err := os.MkdirAll(t.Dir, 0o700); err != nil {
		return nil, err
	}
	dir, err := os.Open(t.Dir)
	if err != nil {
		return nil, err
	}
	for {
		err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			_ = dir.Close()
			return nil, fmt.Errorf("lock tunnels: %w", err)
		}
		select {
		case <-ctx.Done():
			_ = dir.Close()
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	names, _ := filepath.Glob(filepath.Join(t.Dir, "ses_*.json"))
	for _, name := range names {
		if !t.Alive(strings.TrimSuffix(filepath.Base(name), ".json")) {
			_ = os.Remove(name)
		}
	}
	return func() { _ = dir.Close() }, nil
}

// WaitClosed waits until nobody reads from out any more, which is how a command
// notices that its SSH connection is gone, or until the time is over.
func WaitClosed(out io.Writer, timeout time.Duration) bool {
	f, ok := out.(*os.File)
	if !ok {
		time.Sleep(timeout)
		return false
	}
	fds := []unix.PollFd{{Fd: int32(f.Fd())}}
	n, err := unix.Poll(fds, int(timeout.Milliseconds()))
	return err == nil && n > 0
}
