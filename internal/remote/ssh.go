// Package remote runs kottos on another machine through the system ssh.
package remote

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nostreka/kottos/internal/buildinfo"
)

const (
	// Command makes kottos answer another kottos: it is followed by Version and
	// the command to run.
	Command = "__remote"
	// Version changes when two builds can no longer work together over SSH.
	Version = 1
	// CancelByte on stdin, after any files, asks the other side to cancel. The
	// end of stdin does not: a lost connection must not stop an environment.
	CancelByte = 'c'
)

var (
	// ErrConnection means that ssh could not connect or lost the connection.
	ErrConnection = errors.New("SSH connection failed")
	// ErrUnavailable means that the host was reached but kottos did not answer.
	ErrUnavailable = errors.New("kottos is not available on the host")
	// ErrInvalidHost refuses a destination before it reaches ssh.
	ErrInvalidHost = errors.New("invalid host")
	// ErrPortUnavailable means that the local port of an endpoint is taken.
	ErrPortUnavailable = errors.New("local port is not available")
	// ErrForwardingRefused means that the SSH server does not forward ports.
	ErrForwardingRefused = errors.New("the SSH server refuses port forwarding")
)

const greetingPrefix = "kottos-remote "

// Greeting is the first line of an answer. It separates the answer from what
// shell startup files print and tells the version.
func Greeting() string { return greetingPrefix + strconv.Itoa(Version) }

var hostRe = regexp.MustCompile(`^[A-Za-z0-9_.:@%/+\[\]-]+$`)

// ValidateHost accepts what ssh takes as a destination and nothing that ssh or
// a shell in the user's configuration could read as an option or a command.
func ValidateHost(host string) error {
	name := host[strings.LastIndexAny(host, "@/")+1:]
	if !hostRe.MatchString(host) || name == "" || host[0] == '-' || name[0] == '-' {
		return fmt.Errorf("%w %q: expected an SSH destination such as build-host or user@build-host", ErrInvalidHost, host)
	}
	return nil
}

var plainArgRe = regexp.MustCompile(`^[A-Za-z0-9_./:@%+=,-]+$`)

// Quote joins arguments into a command line that POSIX shells and fish split
// back into exactly the same arguments. Backslashes stay outside the quotes,
// because fish interprets them inside.
func Quote(args []string) (string, error) {
	quoted := make([]string, len(args))
	for i, arg := range args {
		if strings.ContainsRune(arg, 0) {
			return "", fmt.Errorf("argument %q contains a NUL byte", arg)
		}
		if plainArgRe.MatchString(arg) {
			quoted[i] = arg
			continue
		}
		quoted[i] = "'" + strings.NewReplacer(`'`, `'\''`, `\`, `'\\'`).Replace(arg) + "'"
	}
	return strings.Join(quoted, " "), nil
}

// sshCommand prepares ssh to run kottos on host. The user's configuration
// applies, except for settings that would get in the way of a single command.
func sshCommand(host string, options, args []string) (*exec.Cmd, error) {
	if err := ValidateHost(host); err != nil {
		return nil, err
	}
	line, err := Quote(append([]string{"kottos", Command, strconv.Itoa(Version)}, args...))
	if err != nil {
		return nil, err
	}
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrConnection, err)
	}
	argv := []string{"-T", "-a", "-x",
		"-o", "BatchMode=yes", "-o", "RemoteCommand=none", "-o", "ControlMaster=no",
		"-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3"}
	argv = append(append(argv, options...), "--", host, line)
	return exec.Command(ssh, argv...), nil
}

// Call is one kottos command on a host.
type Call struct {
	Host string
	Args []string
	// Send writes the files that the command needs, if any. It runs only after
	// the host has shown that it is compatible.
	Send func(io.Writer) error
	// Receive reads the answer.
	Receive func(io.Reader) error
}

// Run returns nil once Receive has the answer, whatever the answer says.
func (c Call) Run(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cmd, err := sshCommand(c.Host, []string{"-o", "ClearAllForwardings=yes"}, c.Args)
	if err != nil {
		return err
	}
	// Ctrl-C in a terminal must not cut the connection before kottos has asked
	// the other side to cancel.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	stderr := &tail{}
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%w: %v", ErrConnection, err)
	}

	var sendErr error
	compatible, sent, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(sent)
		if c.Send == nil {
			return
		}
		select {
		case <-compatible:
		case <-done:
			return
		}
		// A closed pipe means that the other side has already answered.
		if err := c.Send(stdin); err != nil && !errors.Is(err, syscall.EPIPE) && !errors.Is(err, os.ErrClosed) {
			sendErr = err
			_ = cmd.Process.Kill()
		}
	}()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-done:
			return
		case <-ctx.Done():
		}
		select {
		case <-sent:
			_, _ = stdin.Write([]byte{CancelByte})
			select {
			case <-done:
				return
			case <-time.After(15 * time.Second):
			}
		default: // Without all its files the command cannot start.
		}
		_ = cmd.Process.Kill()
	}()

	out := bufio.NewReader(stdout)
	noise, version, greeted := readGreeting(out)
	var recvErr error
	if greeted && version == Version {
		close(compatible)
		recvErr = c.Receive(out)
	} else {
		_ = stdin.Close() // Whatever answers there may wait for input.
	}
	_, _ = io.Copy(io.Discard, out)
	close(done)
	<-stopped
	waitErr := cmd.Wait()
	<-sent

	switch {
	case greeted && version == Version && recvErr == nil:
		return nil
	case sendErr != nil:
		return sendErr
	case ctx.Err() != nil:
		return ctx.Err()
	case connectionLost(waitErr):
		return fmt.Errorf("%w: %s", ErrConnection, stderr.or("the connection was closed"))
	case greeted && version != Version:
		return fmt.Errorf("%w: kottos on %s speaks remote version %d, this one %d", buildinfo.ErrIncompatibleProtocol, c.Host, version, Version)
	case greeted:
		return recvErr
	case strings.Contains(noise, `"`+Command+`"`):
		return fmt.Errorf("%w: kottos on %s is too old for --host, install the version used here", buildinfo.ErrIncompatibleProtocol, c.Host)
	case cmd.ProcessState.ExitCode() == 127:
		return fmt.Errorf("%w: install it on %s in a directory that is in PATH for non-interactive SSH commands (%s)", ErrUnavailable, c.Host, stderr.or("command not found"))
	default:
		return fmt.Errorf("%w: unexpected answer from %s: %s", ErrUnavailable, c.Host, stderr.or(shorten(noise)))
	}
}

// connectionLost tells a failure of ssh itself, which exits with 255, from one
// of the command.
func connectionLost(err error) bool {
	var exit *exec.ExitError
	return errors.As(err, &exit) && (exit.ExitCode() == 255 || exit.ExitCode() == -1)
}

func readGreeting(r *bufio.Reader) (noise string, version int, ok bool) {
	for {
		line, err := r.ReadString('\n')
		if i := strings.LastIndex(line, greetingPrefix); i >= 0 {
			if n, convErr := strconv.Atoi(strings.TrimSpace(line[i+len(greetingPrefix):])); convErr == nil {
				return noise, n, true
			}
		}
		if len(noise) < 4096 {
			noise += line
		}
		if err != nil {
			return noise, 0, false
		}
	}
}

// tail keeps the end of what ssh prints.
type tail struct{ data []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.data = append(t.data, p...)
	if len(t.data) > 4096 {
		t.data = t.data[len(t.data)-4096:]
	}
	return len(p), nil
}

func (t *tail) or(fallback string) string {
	if s := shorten(string(t.data)); s != "" {
		return s
	}
	return fallback
}

func shorten(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 500 {
		s = "..." + s[len(s)-500:]
	}
	return strings.ToValidUTF8(s, "?")
}
