package session

import (
	"errors"
	"testing"
	"time"
)

// A request whose first attempt lost its connection while sending files waits
// for the place of that attempt. Others are refused at once.
func TestRunSlotOfTheSameRequest(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.CloseStore()
	first, err := mgr.AcquireRunSlot(t.Context(), "a", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.AcquireRunSlot(t.Context(), "another", 1); !errors.Is(err, ErrBusy) {
		t.Fatalf("another request gets %v", err)
	}
	time.AfterFunc(2*runSlotRetry, func() { _ = first.Close() })
	second, err := mgr.AcquireRunSlot(t.Context(), "a", 1)
	if err != nil || second == nil {
		t.Fatalf("the repeated request gets %v, %v", second, err)
	}
	defer second.Close()

	record, err := mgr.CreateRun("a", "fingerprint")
	if err != nil {
		t.Fatal(err)
	}
	defer record.Remove()
	if slot, err := mgr.AcquireRunSlot(t.Context(), "a", 1); slot != nil || err != nil {
		t.Fatalf("a request that has started gets %v, %v", slot, err)
	}
}
