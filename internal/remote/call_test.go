package remote

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nostreka/kottos/internal/buildinfo"
)

// fakeSSH puts a script in place of ssh.
func fakeSSH(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
}

func TestFilesWaitForACompatibleHost(t *testing.T) {
	received := filepath.Join(t.TempDir(), "received")
	call := func(ctx context.Context) (sent bool, err error) {
		err = Call{
			Host: "host",
			Send: func(w io.Writer) error {
				sent = true
				_, err := w.Write([]byte("private"))
				return err
			},
			Receive: func(r io.Reader) error { _, err := io.ReadAll(r); return err },
		}.Run(ctx)
		return sent, err
	}

	fakeSSH(t, "echo 'kottos-remote 99'; cat > '"+received+"'; exit 1\n")
	if sent, err := call(context.Background()); sent || !errors.Is(err, buildinfo.ErrIncompatibleProtocol) {
		t.Errorf("another version: sent %v, %v", sent, err)
	}
	if data, err := os.ReadFile(received); err != nil || len(data) != 0 {
		t.Errorf("the host received %q, %v", data, err)
	}

	fakeSSH(t, `echo '{"command": "__remote"}'; exit 1`+"\n")
	if sent, err := call(context.Background()); sent || !errors.Is(err, buildinfo.ErrIncompatibleProtocol) {
		t.Errorf("a version without hosts: sent %v, %v", sent, err)
	}

	fakeSSH(t, "exec sleep 30\n")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	began := time.Now()
	if sent, err := call(ctx); sent || !errors.Is(err, context.DeadlineExceeded) || time.Since(began) > 10*time.Second {
		t.Errorf("canceled while waiting: sent %v, %v after %s", sent, err, time.Since(began))
	}

	fakeSSH(t, "echo '"+Greeting()+"'; head -c 7 > '"+received+"'\n")
	if sent, err := call(context.Background()); !sent || err != nil {
		t.Errorf("a compatible host: sent %v, %v", sent, err)
	}
	if data, _ := os.ReadFile(received); string(data) != "private" {
		t.Errorf("the host received %q", data)
	}
}

func TestUnpackNoticesEveryMissingPart(t *testing.T) {
	src := t.TempDir()
	for _, name := range []string{"a", "b", "c"} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if err := Pack(context.Background(), &buf, []Item{{Name: "tree", Path: src}}); err != nil {
		t.Fatal(err)
	}
	full := buf.Bytes()
	if err := Unpack(context.Background(), bytes.NewReader(full), t.TempDir(), true); err != nil {
		t.Fatal(err)
	}
	// Entries end at multiples of 512, where tar takes the end for a proper one.
	cuts := []int{len(full) - 1}
	for n := 0; n < len(full); n += 512 {
		cuts = append(cuts, n)
	}
	for _, n := range cuts {
		if err := Unpack(context.Background(), bytes.NewReader(full[:n]), t.TempDir(), true); err == nil {
			t.Errorf("%d of %d bytes passed for the whole archive", n, len(full))
		}
	}
}
