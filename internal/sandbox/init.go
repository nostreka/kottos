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

// stopGrace is how long the environment may take to stop before it is killed.
const stopGrace = 3 * time.Second

// Descriptors that Start passes to the first process of the environment.
const (
	configFD   = 4
	progressFD = 5
	statusFD   = 6
	listenerFD = 7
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

// runInit is the first process of the environment's PID namespace. The kernel
// ends all others with it, so nothing can outlive the deadline it enforces.
func runInit() (int, error) {
	// The listener belongs to the host network. Keep the command from taking it
	// out of this process.
	if err := denyInspection(); err != nil {
		return 126, fmt.Errorf("protect the network boundary: %w", err)
	}
	// Signals reach the whole process group. Outlive the command to report its
	// exit code. Notify, unlike Ignore, is not inherited by the command.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGINT, syscall.SIGHUP)
	terminated := make(chan os.Signal, 1)
	signal.Notify(terminated, syscall.SIGTERM)

	// Tells the opener with one byte each that the command runs and has exited.
	syscall.CloseOnExec(progressFD)
	progress := os.NewFile(progressFD, "progress")

	// Only bwrap on the host holds the other end, so this one ends with it.
	syscall.CloseOnExec(statusFD)
	orphaned := make(chan struct{}, 1)
	go func() {
		_, _ = io.Copy(io.Discard, os.NewFile(statusFD, "bwrap status"))
		orphaned <- struct{}{}
	}()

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
	finish := func() {
		// Whatever is left releases the log pipe, so io.Copy reaches its end.
		_ = syscall.Kill(-1, syscall.SIGKILL)
		select {
		case <-copyDone:
		case <-time.After(5 * time.Second):
		}
		_ = logR.SetReadDeadline(time.Now())
		_ = logR.Close()
		select {
		case <-copyDone:
		case <-time.After(2 * time.Second):
		}
		_ = logWriter.Close()
	}

	_, _ = progress.Write([]byte{0})
	exited, allExited := reap(cmd.Process.Pid)

	var ttlC <-chan time.Time
	if config.DeadlineUnixNano > 0 {
		timer := time.NewTimer(time.Until(time.Unix(0, config.DeadlineUnixNano)))
		defer timer.Stop()
		ttlC = timer.C
	}

	stopCode := 0
	var killC <-chan time.Time
	stop := func(code int) {
		if killC == nil {
			stopCode, killC = code, time.After(stopGrace)
		}
	}
	for {
		select {
		case status := <-exited:
			code := status.ExitStatus()
			if status.Signaled() {
				code = 128 + int(status.Signal())
			}
			if killC != nil {
				code = stopCode
			}
			if killC != nil || code != 0 {
				finish()
				return code, nil
			}
			// The command may leave processes behind on purpose. Stay with them,
			// but let the opener know, once the log has what the command wrote.
			waitForEmptyPipe(logR, copyDone)
			_, _ = progress.Write([]byte{0})
		case <-allExited:
			finish()
			return stopCode, nil
		case <-terminated:
			// The command is in the same process group and got the signal too.
			stop(128 + int(syscall.SIGTERM))
		case <-orphaned:
			// A signal to the group ends bwrap as well. Do not repeat it,
			// because many programs take a second one as an order to give up.
			select {
			case <-terminated:
			case <-time.After(50 * time.Millisecond):
				if killC == nil {
					_ = syscall.Kill(-1, syscall.SIGTERM)
				}
			}
			stop(128 + int(syscall.SIGTERM))
		case <-ttlC:
			_ = syscall.Kill(-1, syscall.SIGTERM)
			stop(124)
		case <-killC:
			finish()
			return stopCode, nil
		}
	}
}

// reap collects every process that ends in the environment, as its first
// process has to. exited delivers the status of the process main. allExited is
// closed afterwards, when no process is left.
func reap(main int) (exited <-chan syscall.WaitStatus, allExited <-chan struct{}) {
	status, done := make(chan syscall.WaitStatus, 1), make(chan struct{})
	go func() {
		defer close(done)
		for {
			var ws syscall.WaitStatus
			pid, err := syscall.Wait4(-1, &ws, 0, nil)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if err != nil {
				return
			}
			if pid == main {
				status <- ws
			}
		}
	}()
	return status, done
}

// waitForEmptyPipe waits until everything written to r so far has been read.
func waitForEmptyPipe(r *os.File, copyDone <-chan struct{}) {
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if n, err := pipeUnreadBytes(r); err == nil && n == 0 {
			return
		}
		select {
		case <-copyDone:
			return
		case <-time.After(5 * time.Millisecond):
		}
	}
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
