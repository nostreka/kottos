package session

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/nostreka/kottos/internal/sandbox"
)

const testImageData = 8 << 20

// writeImageSource creates a profile directory with its own random content, so
// that no file system can share the data of two images.
func writeImageSource(t *testing.T, bin string) string {
	t.Helper()
	dir := t.TempDir()
	if err := copyFile(bin, filepath.Join(dir, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, testImageData)
	_, _ = rand.Read(data)
	for name, content := range map[string][]byte{
		"data":                data,
		"kottos.profile.json": []byte(`{"version":1,"name":"demo","command":["./app"],"env":{"DEMO_TOKEN":"hunter2-value"},"healthcheck":{"path":"/healthz"}}`),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func addImage(t *testing.T, mgr *Manager, src string) *Image {
	t.Helper()
	img, reused, err := mgr.AddImage(context.Background(), src)
	if err != nil || reused {
		t.Fatalf("AddImage: reused=%v err=%v", reused, err)
	}
	return img
}

func promoteImage(t *testing.T, mgr *Manager, img *Image) {
	t.Helper()
	if _, err := mgr.PromoteImage(context.Background(), img.Name+"@"+img.ID, ""); err != nil {
		t.Fatalf("PromoteImage: %v", err)
	}
}

func openImage(mgr *Manager, ref, requestID string) (*OpenResult, error) {
	img, p, err := mgr.ResolveImage(context.Background(), ref)
	if err != nil {
		return nil, err
	}
	return mgr.Open(context.Background(), OpenOptions{Profile: p, Image: img, RequestID: requestID})
}

func imageIDs(images []Image) []string {
	ids := []string{}
	for _, img := range images {
		ids = append(ids, img.ID)
	}
	return ids
}

// Set KOTTOS_TEST_FS to a directory on a file system that nothing else uses to
// compare the reported bytes with its real free space.
func TestImageGCKeepsUsedImagesAndFreesSpace(t *testing.T) {
	quiet := os.Getenv("KOTTOS_TEST_FS")
	stateDir := t.TempDir()
	if quiet != "" {
		var err error
		if stateDir, err = os.MkdirTemp(quiet, "state-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(stateDir) })
	}
	mgr, err := NewManager(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	bin := buildExampleBinary(t)

	active := addImage(t, mgr, writeImageSource(t, bin))
	promoteImage(t, mgr, active)
	opened, err := openImage(mgr, "demo@latest", "req-image")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.Close(opened.Session.ID, "") })
	previous := addImage(t, mgr, writeImageSource(t, bin))
	promoteImage(t, mgr, previous)
	latest := addImage(t, mgr, writeImageSource(t, bin))
	promoteImage(t, mgr, latest)
	unused := addImage(t, mgr, writeImageSource(t, bin))

	foreign := filepath.Join(mgr.store.imagesDir, "somebody-elses")
	if err := os.Mkdir(foreign, 0o700); err != nil {
		t.Fatal(err)
	}

	// The budget is too small for what must stay.
	before, err := freeBytes(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := mgr.GCImages(ctx, 1)
	if err != nil {
		t.Fatalf("GCImages: %v", err)
	}
	after, err := freeBytes(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := imageIDs(res.Removed); !slices.Equal(got, []string{unused.ID}) {
		t.Fatalf("removed %v, want only %s", got, unused.ID)
	}
	if got := imageIDs(res.Kept); !slices.Equal(got, []string{active.ID, previous.ID, latest.ID}) || !res.OverBudget {
		t.Fatalf("unexpected result: %+v", res)
	}
	assertGone(t, unused.Path)
	if _, err := os.Stat(foreign); err != nil {
		t.Fatalf("a foreign directory was touched: %v", err)
	}
	t.Logf("free space %d -> %d (%d), reported %d, image %d bytes", before, after, after-before, res.FreedBytes, unused.Bytes)
	if quiet != "" {
		const slack = 256 << 10 // The state database shares the file system.
		for what, got := range map[string]int64{"measured": after - before, "reported": res.FreedBytes} {
			if diff := got - unused.Bytes; diff < -slack || diff > slack {
				t.Errorf("%s %d freed bytes, the image occupied %d", what, got, unused.Bytes)
			}
		}
	}

	// The older session still works and a repeated request finds it.
	resp, err := http.Get(opened.Session.Endpoint + "/healthz")
	if err != nil {
		t.Fatalf("the active session: %v", err)
	}
	_ = resp.Body.Close()
	again, err := openImage(mgr, "demo@latest", "req-image")
	if err != nil || !again.Reused || again.Session.ImageID != active.ID {
		t.Fatalf("expected the session on %s, got %+v, %v", active.ID, again, err)
	}

	// Once it is closed nothing protects its image, but its evidence stays.
	if _, err := mgr.Close(opened.Session.ID, ""); err != nil {
		t.Fatal(err)
	}
	if res, err = mgr.GCImages(ctx, 0); err != nil || !slices.Equal(imageIDs(res.Removed), []string{active.ID}) {
		t.Fatalf("expected %s to be removed, got %+v, %v", active.ID, res, err)
	}
	sess, err := mgr.Get(opened.Session.ID)
	if err != nil {
		t.Fatal(err)
	}
	redactor, ok := mgr.sessionRedactor(*sess)
	if !ok || strings.Contains(redactor.Text("hunter2-value"), "hunter2") {
		t.Fatal("evidence lost its redaction together with the image")
	}
	if _, err := openImage(mgr, "demo@"+active.ID, ""); !errors.Is(err, ErrImageNotFound) {
		t.Fatalf("expected ErrImageNotFound, got %v", err)
	}
}

func TestImageGCRespectsBudget(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin := buildExampleBinary(t)
	oldest := addImage(t, mgr, writeImageSource(t, bin))
	newer := addImage(t, mgr, writeImageSource(t, bin))
	res, err := mgr.GCImages(context.Background(), newer.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(imageIDs(res.Removed), []string{oldest.ID}) || res.OverBudget || res.StoreBytes != newer.Bytes {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestPromoteImage(t *testing.T) {
	stateDir := t.TempDir()
	mgr, err := NewManager(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	bin := buildExampleBinary(t)
	srcA := writeImageSource(t, bin)
	a := addImage(t, mgr, srcA)
	b := addImage(t, mgr, writeImageSource(t, bin))
	if same, reused, err := mgr.AddImage(ctx, srcA); err != nil || !reused || same.Path != a.Path {
		t.Fatalf("expected the stored image, got %+v, %v, %v", same, reused, err)
	}

	for _, step := range []struct {
		img      *Image
		ifLatest string
		want     error
	}{
		{a, b.ID, ErrChannelChanged},
		{a, "none", nil},
		{b, a.ID, nil},
		{b, "none", nil}, // Already the latest.
		{a, "none", ErrChannelChanged},
	} {
		if _, err := mgr.PromoteImage(ctx, "demo@"+step.img.ID, step.ifLatest); !errors.Is(err, step.want) {
			t.Fatalf("promote %s if %s: got %v, want %v", step.img.ID, step.ifLatest, err, step.want)
		}
	}

	// Another process sees the same channels.
	if err := mgr.CloseStore(); err != nil {
		t.Fatal(err)
	}
	if mgr, err = NewManager(stateDir); err != nil {
		t.Fatal(err)
	}
	for channel, want := range map[string]string{ChannelLatest: b.ID, ChannelPrevious: a.ID} {
		if img, _, err := mgr.ResolveImage(ctx, "demo@"+channel); err != nil || img.ID != want {
			t.Fatalf("%s: got %+v, %v, want %s", channel, img, err, want)
		}
	}
	if img, _, err := mgr.ResolveImage(ctx, "unknown@latest"); img != nil || err != nil {
		t.Fatalf("expected no image, got %+v, %v", img, err)
	}
}

func TestInterruptedImageAddLeavesNothing(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	src := writeImageSource(t, buildExampleBinary(t))
	entries := func() int {
		list, err := os.ReadDir(mgr.store.imagesDir)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}

	// An error while copying.
	pipe := filepath.Join(src, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mgr.AddImage(context.Background(), src); !errors.Is(err, ErrInvalidImage) {
		t.Fatalf("expected ErrInvalidImage, got %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := mgr.AddImage(canceled, src); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if n := entries(); n != 0 {
		t.Fatalf("%d directories left", n)
	}

	// A killed process leaves its directory and loses the lock.
	dir, lock, err := mgr.newImageDir(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mgr.store.imagesDir, dir, "partial"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err := mgr.GCImages(context.Background(), 0); err != nil || res.Leftovers != 0 || entries() != 1 {
		t.Fatalf("a running addition was disturbed: %+v, %v", res, err)
	}
	_ = lock.Close()
	if res, err := mgr.GCImages(context.Background(), 0); err != nil || res.Leftovers != 1 || entries() != 0 {
		t.Fatalf("the leftover stayed: %+v, %v", res, err)
	}
}

func TestStoredImageIsReadOnlyForSessions(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	script := "if (: > ./changed); then exit 3; fi; : > \"$KOTTOS_VOLUME/ok\" && exec sleep 60"
	if err := os.WriteFile(filepath.Join(src, "kottos.profile.json"),
		fmt.Appendf(nil, `{"version":1,"name":"demo","command":["sh","-c",%q],"permissions":{"tools":["sleep"]}}`, script), 0o644); err != nil {
		t.Fatal(err)
	}
	img := addImage(t, mgr, src)
	res, err := openImage(mgr, "demo@"+img.ID, "")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.Close(res.Session.ID, "") })
	assertGone(t, filepath.Join(img.Path, "changed"))

	// By its path the image would be neither protected nor read-only.
	p := *makeBinaryProfile(filepath.Join(img.Path, "app"), "demo")
	p.SourcePath = filepath.Join(img.Path, "kottos.profile.json")
	if _, err := mgr.Open(context.Background(), OpenOptions{Profile: &p}); !errors.Is(err, sandbox.ErrDenied) {
		t.Fatalf("expected ErrDenied, got %v", err)
	}
}

func TestImageGCDuringOpen(t *testing.T) {
	stateDir := t.TempDir()
	setup, err := NewManager(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	bin := buildExampleBinary(t)
	for i := range 5 {
		img := addImage(t, setup, writeImageSource(t, bin))
		var wg sync.WaitGroup
		var opened *OpenResult
		var openErr, gcErr error
		for _, fn := range []func(*Manager){
			func(m *Manager) { opened, openErr = openImage(m, "demo@"+img.ID, fmt.Sprintf("req-%d", i)) },
			func(m *Manager) { _, gcErr = m.GCImages(context.Background(), 0) },
		} {
			mgr, err := NewManager(stateDir)
			if err != nil {
				t.Fatal(err)
			}
			wg.Go(func() { fn(mgr); _ = mgr.CloseStore() })
		}
		wg.Wait()
		if gcErr != nil {
			t.Fatalf("GCImages: %v", gcErr)
		}
		if openErr != nil {
			// The cleanup won. The profile can vanish before the reservation.
			if !errors.Is(openErr, ErrImageNotFound) {
				t.Fatalf("open: %v", openErr)
			}
			continue
		}
		if _, err := os.Stat(filepath.Join(img.Path, "data")); err != nil {
			t.Fatalf("the image of a running session was removed: %v", err)
		}
		if _, err := setup.Close(opened.Session.ID, ""); err != nil {
			t.Fatal(err)
		}
	}
}

func TestImagesAreAddedToExistingState(t *testing.T) {
	stateDir := t.TempDir()
	mgr, err := NewManager(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	err = mgr.store.immediate(context.Background(), func(conn *sql.Conn) error {
		_, err := conn.ExecContext(context.Background(), "DROP TABLE images; DROP TABLE image_channels; ALTER TABLE sessions DROP COLUMN image_id")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = mgr.CloseStore()
	if mgr, err = NewManager(stateDir); err != nil {
		t.Fatal(err)
	}
	if images, err := mgr.Images(context.Background(), ""); err != nil || len(images) != 0 {
		t.Fatalf("got %v, %v", images, err)
	}
}
