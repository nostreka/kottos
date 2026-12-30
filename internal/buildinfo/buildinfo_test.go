package buildinfo

import (
	"errors"
	"runtime"
	"testing"

	"github.com/nostreka/kottos/internal/profile"
)

func TestCurrentDefaults(t *testing.T) {
	origVersion, origCommit, origDate, origRepo := Version, Commit, BuildDate, SourceRepo
	t.Cleanup(func() {
		Version, Commit, BuildDate, SourceRepo = origVersion, origCommit, origDate, origRepo
	})

	Version = "v0.1.0"
	Commit = "abcdef0123456789abcdef0123456789abcdef01"
	BuildDate = "2026-12-30T09:00:00Z"
	SourceRepo = "github.com/nostreka/kottos"

	info := Current()
	if info.Version != "v0.1.0" {
		t.Fatalf("expected version v0.1.0, got %q", info.Version)
	}
	if info.Commit != Commit {
		t.Fatalf("expected commit %q, got %q", Commit, info.Commit)
	}
	if info.BuildDate != BuildDate {
		t.Fatalf("expected build date %q, got %q", BuildDate, info.BuildDate)
	}
	if info.SourceRepo != "github.com/nostreka/kottos" {
		t.Fatalf("expected source repo github.com/nostreka/kottos, got %q", info.SourceRepo)
	}
	if info.ProtocolVersion != ProtocolVersion {
		t.Fatalf("expected protocol version %d, got %d", ProtocolVersion, info.ProtocolVersion)
	}
	if info.ProfileVersion != profile.SupportedVersion {
		t.Fatalf("expected profile version %d, got %d", profile.SupportedVersion, info.ProfileVersion)
	}
	if info.OS != runtime.GOOS || info.Arch != runtime.GOARCH {
		t.Fatalf("unexpected platform %s/%s", info.OS, info.Arch)
	}
}

func TestCheckProtocol(t *testing.T) {
	if err := CheckProtocol(ProtocolVersion); err != nil {
		t.Fatalf("expected current protocol v%d to be accepted, got %v", ProtocolVersion, err)
	}
	err := CheckProtocol(ProtocolVersion + 1)
	if !errors.Is(err, ErrIncompatibleProtocol) {
		t.Fatalf("expected ErrIncompatibleProtocol, got %v", err)
	}
}
