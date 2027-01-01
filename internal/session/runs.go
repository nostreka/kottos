package session

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// RunRetention is how long the output and the result of a command stay after
// its end.
const RunRetention = 24 * time.Hour

// ErrRunNotFound means that no command with this request ID has started, or that
// its result has been removed.
var ErrRunNotFound = errors.New("run not found")

const (
	runOutputFile  = "output"
	runRequestFile = "request"
	runCancelFile  = "cancel"
)

// RunRecord is what the store keeps of one command that runs without its caller.
// The process that runs it holds a lock on Output, so that everybody can tell
// whether it is still there.
type RunRecord struct {
	Output *os.File
	dir    string
}

func (m *Manager) runDir(requestID string) string {
	sum := sha256.Sum256([]byte(requestID))
	return filepath.Join(m.StateDir, "runs", hex.EncodeToString(sum[:]))
}

// CreateRun claims a request ID and returns its record with the lock on Output,
// which is open for appending. Of several callers only one succeeds, the others
// get os.ErrExist.
func (m *Manager) CreateRun(requestID, fingerprint string) (*RunRecord, error) {
	dir := m.runDir(requestID)
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return nil, err
	}
	// The record appears complete and locked, or not at all.
	tmp, err := os.MkdirTemp(filepath.Dir(dir), ".new-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	if err := os.WriteFile(filepath.Join(tmp, runRequestFile), []byte(fingerprint), 0o600); err != nil {
		return nil, err
	}
	output, err := os.OpenFile(filepath.Join(tmp, runOutputFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	err = syscall.Flock(int(output.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		err = os.Rename(tmp, dir)
	}
	if err != nil {
		_ = output.Close()
		if errors.Is(err, os.ErrExist) || errors.Is(err, syscall.ENOTEMPTY) {
			return nil, os.ErrExist
		}
		return nil, err
	}
	return &RunRecord{Output: output, dir: dir}, nil
}

// OpenRun finds the record of a request ID for reading. An empty fingerprint
// accepts any request.
func (m *Manager) OpenRun(requestID, fingerprint string) (*RunRecord, error) {
	dir := m.runDir(requestID)
	known, err := os.ReadFile(filepath.Join(dir, runRequestFile))
	var output *os.File
	if err == nil {
		output, err = os.Open(filepath.Join(dir, runOutputFile))
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s has not started a command here, or its result was removed after %s", ErrRunNotFound, requestID, RunRetention)
	}
	if err != nil {
		return nil, err
	}
	if fingerprint != "" && fingerprint != string(known) {
		_ = output.Close()
		return nil, fmt.Errorf("%w: %s belongs to another command or to other files", ErrRequestIDConflict, requestID)
	}
	return &RunRecord{Output: output, dir: dir}, nil
}

// Ended reports whether the process that runs the command is gone. It must not
// be called by that process.
func (r *RunRecord) Ended() bool {
	fd := int(r.Output.Fd())
	if syscall.Flock(fd, syscall.LOCK_SH|syscall.LOCK_NB) != nil {
		return false
	}
	_ = syscall.Flock(fd, syscall.LOCK_UN)
	return true
}

// Cancel asks the process that runs the command to stop it.
func (r *RunRecord) Cancel() error {
	return os.WriteFile(filepath.Join(r.dir, runCancelFile), nil, 0o600)
}

// Remove forgets a run that never started.
func (r *RunRecord) Remove() {
	_ = os.RemoveAll(r.dir)
	_ = r.Output.Close()
}

// RunCanceled reports whether somebody has called Cancel.
func (m *Manager) RunCanceled(requestID string) bool {
	_, err := os.Stat(filepath.Join(m.runDir(requestID), runCancelFile))
	return err == nil
}

// RemoveOldRuns deletes the records of commands that ended long ago, and the
// files of commands whose owner was killed.
func (m *Manager) RemoveOldRuns() {
	m.removeUnusedUploads()
	root := filepath.Join(m.StateDir, "runs")
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		dir := filepath.Join(root, e.Name())
		output, err := os.Open(filepath.Join(dir, runOutputFile))
		if err != nil {
			// What an interrupted creation or removal has left.
			if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > RunRetention {
				_ = os.RemoveAll(dir)
			}
			continue
		}
		info, err := output.Stat()
		if err == nil && time.Since(info.ModTime()) > RunRetention && (&RunRecord{Output: output}).Ended() {
			_ = os.RemoveAll(dir)
		}
		_ = output.Close()
	}
}
