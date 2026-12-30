package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/nostreka/kottos/internal/redact"
	"golang.org/x/sys/unix"
)

const initArg = "__sandbox-init"

// Descriptors that Start passes to the first process of the environment.
const (
	configFD   = 4
	listenerFD = 5
)

type initConfig struct {
	Command []string `json:"command"`
	// ForwardPort is the loopback port served through the inherited listener.
	ForwardPort int `json:"forward_port,omitempty"`
	// DeadlineUnixNano terminates the environment at this UTC Unix nanosecond timestamp when positive.
	DeadlineUnixNano int64 `json:"deadline_unix_nano,omitempty"`
	// RedactSecrets holds literal secret values to redact from stdout/stderr before writing to the log.
	RedactSecrets []string `json:"redact_secrets,omitempty"`
}

// RunInit takes over when this process was started by Plan.Start inside an
// environment, and never returns then. Call it first in main.
func RunInit() {
	if len(os.Args) != 2 || os.Args[1] != initArg {
		return
	}
	code, err := runInit()
	if err != nil {
		fmt.Fprintf(os.Stderr, "kottos: %v\n", err)
	}
	os.Exit(code)
}

func runInit() (int, error) {
	// The listener belongs to the host network. Keep the command from taking it
	// out of this process.
	if err := denyInspection(); err != nil {
		return 126, fmt.Errorf("protect the network boundary: %w", err)
	}
	// Signals reach the whole process group. Outlive the command to report its
	// exit code. Notify, unlike Ignore, is not inherited by the command.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	configFile := os.NewFile(configFD, "config")
	var config initConfig
	err := json.NewDecoder(configFile).Decode(&config)
	_ = configFile.Close()
	if err != nil {
		return 126, fmt.Errorf("read configuration: %w", err)
	}

	if config.ForwardPort > 0 {
		file := os.NewFile(listenerFD, "listener")
		listener, err := net.FileListener(file)
		_ = file.Close()
		if err != nil {
			return 126, fmt.Errorf("open listener: %w", err)
		}
		go forward(listener, net.JoinHostPort("127.0.0.1", strconv.Itoa(config.ForwardPort)))
	}

	// Pipe child stdout/stderr through an explicit *os.File pipe so cmd.Wait
	// returns immediately when the main command exits even if a background child
	// still holds stdout open.
	logR, logW, err := os.Pipe()
	if err != nil {
		return 126, fmt.Errorf("create log pipe: %w", err)
	}
	logWriter := redact.NewLineWriter(os.Stdout, redact.New(config.RedactSecrets...))

	cmd := exec.Command(config.Command[0], config.Command[1:]...)
	cmd.Stdout = logW
	cmd.Stderr = logW
	if err = cmd.Start(); err != nil {
		_ = logW.Close()
		_ = logR.Close()
		return 127, err
	}
	_ = logW.Close()

	copyDone := make(chan struct{})
	go func() {
		defer close(copyDone)
		_, _ = io.Copy(logWriter, logR)
	}()
	drainLogs := func(killChildren bool) {
		if killChildren {
			// Kill any remaining background processes in this PID namespace so they
			// release inherited stdout/stderr descriptors and io.Copy reaches EOF.
			_ = syscall.Kill(-1, syscall.SIGKILL)
			select {
			case <-copyDone:
			case <-time.After(5 * time.Second):
			}
		} else {
			// Exit code 0 may leave an intentional surviving child; do not kill it.
			// Wait until EOF or until the pipe buffer is empty (TIOCINQ/FIONREAD == 0),
			// using SyscallConn so logR stays in Go's netpoller and Close() unblocks io.Copy immediately.
			if n, ierr := pipeUnreadBytes(logR); ierr != nil || n > 0 {
				deadline := time.Now().Add(5 * time.Second)
				ticker := time.NewTicker(5 * time.Millisecond)
				defer ticker.Stop()
			drainWait:
				for {
					select {
					case <-copyDone:
						break drainWait
					case <-ticker.C:
						if n, ierr := pipeUnreadBytes(logR); ierr == nil && n == 0 {
							break drainWait
						}
						if time.Now().After(deadline) {
							break drainWait
						}
					}
				}
			}
		}
		_ = logR.SetReadDeadline(time.Now())
		_ = logR.Close()
		select {
		case <-copyDone:
		case <-time.After(2 * time.Second):
		}
		_ = logWriter.Close()
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	var ttlC <-chan time.Time
	if config.DeadlineUnixNano > 0 {
		remaining := time.Until(time.Unix(0, config.DeadlineUnixNano))
		if remaining <= 0 {
			remaining = time.Nanosecond
		}
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		ttlC = timer.C
	}

	select {
	case err = <-waitDone:
	case <-ttlC:
		// Signal every process in this PID namespace (except PID 1) to shut down cleanly.
		_ = syscall.Kill(-1, syscall.SIGTERM)
		select {
		case <-waitDone:
		case <-time.After(2 * time.Second):
		}
		drainLogs(true)
		// Exiting PID 1 causes the kernel to SIGKILL any remaining processes in the namespace.
		return 124, nil
	}
	drainLogs(err != nil)

	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return 128 + int(status.Signal()), nil
		}
		return exit.ExitCode(), nil
	}
	if err != nil {
		return 127, err
	}
	return 0, nil
}

// pipeUnreadBytes queries the kernel pipe buffer size via SyscallConn so f
// stays registered with Go's netpoller (unlike f.Fd(), which switches it to
// blocking mode and prevents Close() from waking a blocked Read()).
func pipeUnreadBytes(f *os.File) (int, error) {
	rc, err := f.SyscallConn()
	if err != nil {
		return 0, err
	}
	var (
		n    int
		ierr error
	)
	if err := rc.Control(func(fd uintptr) {
		n, ierr = unix.IoctlGetInt(int(fd), unix.TIOCINQ)
	}); err != nil {
		return 0, err
	}
	return n, ierr
}

func forward(listener net.Listener, target string) {
	for {
		client, err := listener.Accept()
		if err != nil {
			fmt.Fprintf(os.Stderr, "kottos: endpoint closed: %v\n", err)
			return
		}
		go func() {
			defer client.Close()
			server, err := net.Dial("tcp", target)
			if err != nil {
				return
			}
			defer server.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				pipe(server, client)
			}()
			pipe(client, server)
			<-done
		}()
	}
}

// pipe copies one direction and passes on its end, keeping the other one open.
func pipe(dst, src net.Conn) {
	_, err := io.Copy(dst, src)
	if err != nil {
		_ = dst.Close()
		_ = src.Close()
		return
	}
	_ = dst.(*net.TCPConn).CloseWrite()
}
