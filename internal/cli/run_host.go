package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nostreka/kottos/internal/remote"
	"github.com/nostreka/kottos/internal/sandbox"
	"github.com/nostreka/kottos/internal/session"
	"github.com/nostreka/kottos/internal/worktree"
)

const (
	// runOwnerCommand is the process on the host that owns a command. It writes
	// the output and the answer to the record of the run, which connections read.
	runOwnerCommand = "__run"
	// Files that the owner inherits.
	ownerOutputFD = 3
	ownerUploadFD = 4
	ownerCacheFD  = 5 // absent with --no-cache
	// The place of the run comes last, when their number is limited. The owner
	// keeps it until it ends.
	ownerLastFD = 6

	// maxRunOutput keeps a command that prints without end from filling the disk.
	maxRunOutput = 1 << 30

	// uploadStall is how long the files of a run may stop arriving. A caller that
	// vanished without closing the connection must not keep its place.
	uploadStall = time.Minute
)

// errRunLost means that nobody knows how a command ended.
var errRunLost = errors.New("the result is unknown")

// ownedRun travels to the owner on stdin, because it holds variables.
type ownedRun struct {
	RequestID string     `json:"request_id"`
	StateDir  string     `json:"state_dir"`
	UploadDir string     `json:"upload_dir"`
	ToolDirs  []string   `json:"tool_dirs"`
	Request   runRequest `json:"request"`

	CacheDir    string              `json:"cache_dir,omitempty"`
	Cache       *runCache           `json:"cache,omitempty"`
	CacheLimits sandbox.CacheLimits `json:"cache_limits"`
	RunLimits   sandbox.RunLimits   `json:"run_limits"`
}

// arrivals notes when data arrives.
type arrivals struct {
	io.Reader
	last atomic.Int64
}

func (a *arrivals) Read(p []byte) (int, error) {
	n, err := a.Reader.Read(p)
	a.last.Store(time.Now().UnixNano())
	return n, err
}

// watch ends this process when nothing arrives for the given time. A read that
// waits for a dead connection cannot be interrupted in another way. The next
// command removes the files.
func (a *arrivals) watch(stall time.Duration) (stop func()) {
	a.last.Store(time.Now().UnixNano())
	ticker, done := time.NewTicker(stall/10), make(chan struct{})
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if time.Since(time.Unix(0, a.last.Load())) > stall {
					os.Exit(1)
				}
			}
		}
	}()
	return func() { close(done) }
}

// serveRun answers run on the host. It starts the command unless the request ID
// is known, and then passes on its output. The command goes on when the
// connection is lost.
func serveRun(ctx context.Context, flags parsedFlags, reqID string, streams IO) int {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	err := func() error {
		// Receive reads through the same buffer, so that nothing after the files
		// gets lost in another one.
		arriving := &arrivals{Reader: streams.In}
		in := bufio.NewReaderSize(arriving, worktree.ReceiveBuffer)
		var offset int64
		var fingerprint string
		var err error
		if flags.Offset != "" {
			if offset, err = strconv.ParseInt(flags.Offset, 10, 64); err != nil || offset < 0 {
				return fmt.Errorf("%w: offset %q", session.ErrInvalidOption, flags.Offset)
			}
		} else if fingerprint, err = startRun(ctx, flags, reqID, in, arriving); err != nil {
			return err
		}
		mgr, err := openManager(flags.StateDir)
		if err != nil {
			return err
		}
		defer mgr.CloseStore()
		record, err := mgr.OpenRun(reqID, fingerprint)
		if err != nil {
			return err
		}
		defer record.Output.Close()
		if flags.Cancel {
			if err := record.Cancel(); err != nil {
				return err
			}
		}
		go func() {
			if b, err := in.ReadByte(); err == nil && b == remote.CancelByte {
				_ = record.Cancel()
				return
			}
			cancel() // The connection has ended.
		}()
		return followRun(ctx, record, offset, streams.Out)
	}()
	if err != nil && ctx.Err() == nil {
		if writeAnswer(streams.Out, reqID, nil, err) != nil {
			return 1
		}
	}
	return 0
}

// followRun passes on the output of a run from offset to its end.
func followRun(ctx context.Context, record *session.RunRecord, offset int64, out io.Writer) error {
	answered := false
	for {
		// Everything is written before the owner ends.
		ended := record.Ended()
		next, found, err := remote.CopyFrames(out, record.Output, offset)
		offset, answered = next, answered || found
		if err != nil {
			return err
		}
		if ended && answered {
			return nil
		}
		if ended {
			return fmt.Errorf("%w: kottos was killed or the machine restarted while the command ran. It is not started again, use a new request ID for that", errRunLost)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// startRun receives a command with its files and hands it to an owner, unless
// the request ID is taken. It returns the fingerprint of the request.
func startRun(ctx context.Context, flags parsedFlags, reqID string, in *bufio.Reader, arriving *arrivals) (string, error) {
	header, err := in.ReadBytes('\n')
	if err != nil {
		return "", fmt.Errorf("receive request: %w", err)
	}
	var req runRequest
	if err := json.Unmarshal(header, &req); err != nil {
		return "", fmt.Errorf("%w: request: %v", session.ErrInvalidOption, err)
	}
	place, err := openPlace(ctx, flags)
	if err != nil {
		return "", err
	}
	defer place.release() // The owner keeps the locks.
	// A command that has started needs no place and no more room to return its result.
	if known, err := place.mgr.OpenRun(reqID, ""); err == nil {
		_ = known.Output.Close()
	} else if err := place.openSlot(ctx, reqID); err != nil {
		return "", err
	} else if err := place.openCache(ctx, &req, flags.Owner); err != nil {
		return "", err
	}
	stop := arriving.watch(uploadStall)
	_, err = worktree.Receive(ctx, in, place.tree(), flags.Digest)
	stop()
	if err != nil {
		return "", err
	}
	req.Source.SHA256 = flags.Digest // which Receive has checked
	fingerprint, err := req.fingerprint()
	if err != nil {
		return "", err
	}

	owned := ownedRun{
		RequestID: reqID, StateDir: place.mgr.StateDir, UploadDir: place.upload.Dir, ToolDirs: place.toolDirs, Request: req,
		Cache: place.used, CacheLimits: place.limits, RunLimits: place.run,
	}
	locks := []*os.File{place.upload.Lock()}
	if place.cache != nil {
		owned.CacheDir = place.cache.Dir
		locks = append(locks, place.cache.Lock())
	}
	if place.slot != nil {
		locks = append(locks, place.slot)
	}
	config, err := json.Marshal(owned)
	if err != nil {
		return "", err
	}
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	record, err := place.mgr.CreateRun(reqID, fingerprint)
	if errors.Is(err, os.ErrExist) {
		return fingerprint, nil
	}
	if err != nil {
		return "", err
	}
	owner := exec.Command(self, runOwnerCommand)
	owner.Dir = "/"
	owner.ExtraFiles = append([]*os.File{record.Output}, locks...)
	owner.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	stdin, err := owner.StdinPipe()
	if err == nil {
		err = owner.Start()
	}
	if err != nil {
		record.Remove()
		return "", err
	}
	_ = record.Output.Close()
	_, _ = stdin.Write(config)
	_ = stdin.Close()
	go func() { _ = owner.Wait() }()
	return fingerprint, nil
}

// ownRun is the owner of a run. It ends with the command.
func ownRun(ctx context.Context, stdin io.Reader) int {
	// The command must not inherit the locks.
	for fd := ownerOutputFD; fd <= ownerLastFD; fd++ {
		syscall.CloseOnExec(fd)
	}
	output := &runOutputFile{file: os.NewFile(ownerOutputFD, "output")}
	lock := os.NewFile(ownerUploadFD, "upload")
	var config ownedRun
	run, err := func() (*commandRun, error) {
		if err := json.NewDecoder(stdin).Decode(&config); err != nil {
			return nil, fmt.Errorf("%w: its configuration did not arrive: %v", sandbox.ErrRunFailed, err)
		}
		mgr, err := session.NewManager(config.StateDir)
		if err != nil {
			return nil, err
		}
		place := &runPlace{
			mgr: mgr, upload: mgr.AdoptUpload(config.UploadDir, lock), toolDirs: config.ToolDirs,
			limits: config.CacheLimits, used: config.Cache, run: config.RunLimits,
		}
		if config.CacheDir != "" {
			place.cache = session.AdoptCache(config.CacheDir, os.NewFile(ownerCacheFD, "cache"))
		}
		defer place.finish()

		runCtx, stop := context.WithCancelCause(context.WithoutCancel(ctx))
		defer stop(nil)
		output.stop = stop
		defer context.AfterFunc(ctx, func() {
			stop(fmt.Errorf("%w: kottos was stopped on the host", sandbox.ErrRunFailed))
		})()
		go func() {
			for runCtx.Err() == nil {
				if mgr.RunCanceled(config.RequestID) {
					stop(context.Canceled)
				}
				time.Sleep(100 * time.Millisecond)
			}
		}()
		mux := remote.NewMux(output)
		run, err := config.Request.execute(runCtx, place, mux.Stream(remote.StreamStdout), mux.Stream(remote.StreamStderr))
		if cause := context.Cause(runCtx); cause != nil {
			return nil, cause
		}
		return run, err
	}()
	if writeAnswer(output.file, config.RequestID, run, err) != nil {
		return 1
	}
	return 0
}

// writeAnswer ends the output of a run.
func writeAnswer(w io.Writer, reqID string, run *commandRun, err error) error {
	env := jsonEnvelope{OK: err == nil, RequestID: reqID, Command: "run", Run: run}
	if err != nil {
		env.Error = &jsonError{Code: errorCode(err), Message: err.Error()}
	}
	var answer bytes.Buffer
	writeJSON(&answer, env)
	_, err = remote.NewMux(w).Stream(remote.StreamAnswer).Write(answer.Bytes())
	return err
}

// runOutputFile stops the command when its output cannot be kept, so that a
// shortened one never looks complete.
type runOutputFile struct {
	file *os.File
	size int64
	stop context.CancelCauseFunc
}

func (o *runOutputFile) Write(p []byte) (int, error) {
	if o.size+int64(len(p)) > maxRunOutput {
		err := fmt.Errorf("%w: it printed more than %d MiB", sandbox.ErrRunFailed, maxRunOutput>>20)
		o.stop(err)
		return 0, err
	}
	n, err := o.file.Write(p)
	if err != nil {
		_ = o.file.Truncate(o.size) // Only whole frames can be read.
		o.stop(fmt.Errorf("%w: its output could not be stored: %v", sandbox.ErrRunFailed, err))
		return n, err
	}
	o.size += int64(n)
	return n, nil
}
