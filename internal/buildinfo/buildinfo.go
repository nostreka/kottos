package buildinfo

import (
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/nostreka/kottos/internal/profile"
)

// ProtocolVersion is the CLI and control protocol version implemented by this build.
const ProtocolVersion = 1

// ErrIncompatibleProtocol indicates that the caller requires a different protocol version.
var ErrIncompatibleProtocol = errors.New("incompatible protocol version")

// Build metadata variables overridden at link time via -ldflags.
var (
	Version    = "dev"
	Commit     = ""
	BuildDate  = ""
	SourceRepo = "github.com/nostreka/kottos"
)

// Info describes the build identity and supported contract versions of the binary.
type Info struct {
	Version         string `json:"version"`
	Commit          string `json:"commit"`
	BuildDate       string `json:"build_date,omitempty"`
	SourceRepo      string `json:"source_repo"`
	ProtocolVersion int    `json:"protocol_version"`
	ProfileVersion  int    `json:"profile_version"`
	GoVersion       string `json:"go_version"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
}

// Current returns the resolved build metadata for this binary.
func Current() Info {
	commit := strings.TrimSpace(Commit)
	buildDate := strings.TrimSpace(BuildDate)
	if commit == "" || buildDate == "" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, setting := range bi.Settings {
				switch setting.Key {
				case "vcs.revision":
					if commit == "" {
						commit = setting.Value
					}
				case "vcs.time":
					if buildDate == "" {
						buildDate = setting.Value
					}
				}
			}
		}
	}
	if commit == "" {
		commit = "unknown"
	}

	version := strings.TrimSpace(Version)
	if version == "" {
		version = "dev"
	}

	sourceRepo := strings.TrimSpace(SourceRepo)
	if sourceRepo == "" {
		sourceRepo = "github.com/nostreka/kottos"
	}

	return Info{
		Version:         version,
		Commit:          commit,
		BuildDate:       buildDate,
		SourceRepo:      sourceRepo,
		ProtocolVersion: ProtocolVersion,
		ProfileVersion:  profile.SupportedVersion,
		GoVersion:       runtime.Version(),
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
	}
}

// CheckProtocol verifies that this binary implements the required protocol version.
func CheckProtocol(required int) error {
	if required != ProtocolVersion {
		return fmt.Errorf("%w: required v%d, binary implements v%d", ErrIncompatibleProtocol, required, ProtocolVersion)
	}
	return nil
}
