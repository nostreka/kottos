package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// runSlotRetry is how often a repeated request looks for its first attempt.
const runSlotRetry = 200 * time.Millisecond

// AcquireRunSlot takes one of limit places for a command. The place is taken
// until every process that has the returned file is gone or has closed it. When
// all places are taken it fails with ErrBusy, unless one belongs to an earlier
// attempt of the same request, which lost its connection. It waits for that one,
// and returns nil as soon as the command of that attempt has started.
func (m *Manager) AcquireRunSlot(ctx context.Context, requestID string, limit int) (*os.File, error) {
	dir := filepath.Join(m.StateDir, "run-slots")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	for {
		own := false
		for i := range limit {
			slot, err := os.OpenFile(filepath.Join(dir, strconv.Itoa(i)), os.O_CREATE|os.O_RDWR, 0o600)
			if err != nil {
				return nil, err
			}
			err = syscall.Flock(int(slot.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
			if err == nil {
				if err = slot.Truncate(0); err == nil {
					_, err = slot.WriteAt([]byte(requestID), 0)
				}
				if err != nil {
					_ = slot.Close()
					return nil, err
				}
				return slot, nil
			}
			holder, _ := io.ReadAll(slot)
			_ = slot.Close()
			if !errors.Is(err, syscall.EWOULDBLOCK) {
				return nil, err
			}
			own = own || string(holder) == requestID
		}
		if !own {
			return nil, fmt.Errorf("%w: this machine runs at most %d command(s) at the same time. Nothing was started", ErrBusy, limit)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(runSlotRetry):
		}
		if known, err := m.OpenRun(requestID, ""); err == nil {
			_ = known.Output.Close()
			return nil, nil
		}
	}
}
