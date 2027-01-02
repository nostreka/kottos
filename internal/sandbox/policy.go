// Package sandbox decides what an environment may use and runs it within
// those boundaries. A profile requests access, the operator's policy grants it.
package sandbox

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nostreka/kottos/internal/profile"
)

// PolicyVersion is the only supported policy version.
const PolicyVersion = 1

// maxCacheAgeSeconds is a hundred years.
const maxCacheAgeSeconds = 100 * 365 * 24 * 60 * 60

var (
	// ErrDenied means that the environment asked for more than it may use.
	ErrDenied = errors.New("permission denied")
	// ErrInvalidPolicy means that the operator's policy cannot be used.
	ErrInvalidPolicy = errors.New("invalid policy")
	// ErrUnavailable means that this host cannot enforce the boundaries.
	ErrUnavailable = errors.New("sandbox unavailable")
)

// Policy is what the person running Kottos allows profiles to request.
// The zero value allows nothing beyond the defaults.
type Policy struct {
	Version int `json:"version"`
	// Files lists directories and files that profiles may request.
	Files []profile.FileAccess `json:"files,omitempty"`
	// Network is the widest network mode that profiles may request.
	Network string `json:"network,omitempty"`
	// ToolDirs lists directories outside /usr that hold allowed tools.
	ToolDirs []string `json:"tool_dirs,omitempty"`
	// Resources are upper bounds. They also apply when a profile sets none.
	Resources profile.Resources `json:"resources,omitzero"`
	// MaxSlots limits concurrent active environments on this host.
	MaxSlots int `json:"max_slots,omitempty"`
	// DefaultTTLSeconds is the default session lifetime when neither CLI nor profile sets one.
	DefaultTTLSeconds int `json:"default_ttl_seconds,omitempty"`
	// MaxTTLSeconds caps the lifetime any session may request.
	MaxTTLSeconds int `json:"max_ttl_seconds,omitempty"`
	// DefaultEvidenceTTLSeconds is the default post-close evidence retention duration.
	DefaultEvidenceTTLSeconds int `json:"default_evidence_ttl_seconds,omitempty"`
	// MaxEvidenceTTLSeconds caps the post-close evidence retention duration.
	MaxEvidenceTTLSeconds int `json:"max_evidence_ttl_seconds,omitempty"`
	// Cache limits what runs keep for later ones.
	Cache CacheLimits `json:"cache,omitzero"`
	// Run limits the commands of `kottos run` on this machine.
	Run RunLimits `json:"run,omitzero"`
	// Send limits what leaves this machine with --host. Without it, everything may.
	Send *SendLimits `json:"send,omitempty"`

	// SourcePath is the resolved path of the loaded file.
	SourcePath string `json:"-"`
}

// RunLimits bounds the commands of `kottos run`. Zero values set no limit.
type RunLimits struct {
	// MaxConcurrent is how many run at the same time.
	MaxConcurrent int `json:"max_concurrent,omitempty"`
	// Resources hold for all processes of one command together.
	Resources profile.Resources `json:"resources,omitzero"`
	// MaxTimeoutSeconds shortens the time limit of a command.
	MaxTimeoutSeconds int `json:"max_timeout_seconds,omitempty"`
}

// SendLimits lists where worktrees may go and which ones.
type SendLimits struct {
	// Hosts are destinations as in --host.
	Hosts []string `json:"hosts"`
	// Projects are addresses of Git remotes like github.com/owner/name. A * stands
	// for any text without a slash.
	Projects []string `json:"projects"`
}

// AllowsProject reports whether the files of a project may be sent.
func (l *SendLimits) AllowsProject(project string) bool {
	return slices.ContainsFunc(l.Projects, func(pattern string) bool {
		ok, _ := path.Match(pattern, project)
		return ok
	})
}

// CacheLimits bounds the caches of a state directory. Zero values stand for the
// defaults, which WithDefaults fills in.
type CacheLimits struct {
	// MaxBytes is the size of all caches together.
	MaxBytes int64 `json:"max_bytes,omitempty"`
	// MaxAgeSeconds is how long a cache stays after its last use.
	MaxAgeSeconds int64 `json:"max_age_seconds,omitempty"`
	// MinFreePercent is the part of the disk that has to be free before a run.
	MinFreePercent int `json:"min_free_percent,omitempty"`
}

// WithDefaults replaces the limits that are not set.
func (l CacheLimits) WithDefaults() CacheLimits {
	if l.MaxBytes == 0 {
		l.MaxBytes = 20 << 30
	}
	if l.MaxAgeSeconds == 0 {
		l.MaxAgeSeconds = 7 * 24 * 60 * 60
	}
	if l.MinFreePercent == 0 {
		l.MinFreePercent = 20
	}
	return l
}

// MaxAge is how long a cache stays after its last use.
func (l CacheLimits) MaxAge() time.Duration { return time.Duration(l.MaxAgeSeconds) * time.Second }

// DefaultPolicyPath returns the per-user policy location.
func DefaultPolicyPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("determine configuration directory: %w", err)
	}
	return filepath.Join(dir, "kottos", "policy.json"), nil
}

// LoadPolicy reads an explicitly named policy. With an empty path it reads the
// per-user policy, or returns the default one when that file does not exist.
func LoadPolicy(path string) (*Policy, error) {
	explicit := path != ""
	if !explicit {
		var err error
		if path, err = DefaultPolicyPath(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
		}
	}
	data, err := os.ReadFile(path)
	if !explicit && errors.Is(err, os.ErrNotExist) {
		return &Policy{Version: PolicyVersion}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
	}

	var p Policy
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalidPolicy, path, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("%w: %s: unexpected data after the JSON object", ErrInvalidPolicy, path)
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalidPolicy, path, err)
	}
	if p.SourcePath, err = realPath(path); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
	}
	return &p, nil
}

func (p *Policy) validate() error {
	if p.Version != PolicyVersion {
		return fmt.Errorf("unsupported version %d (supported: %d)", p.Version, PolicyVersion)
	}
	for _, f := range p.Files {
		if err := f.Validate(); err != nil {
			return err
		}
		if !filepath.IsAbs(f.Path) {
			return fmt.Errorf("files path %q must be absolute", f.Path)
		}
	}
	for _, dir := range p.ToolDirs {
		if !filepath.IsAbs(dir) || strings.ContainsRune(dir, 0) {
			return fmt.Errorf("tool_dirs path %q must be absolute", dir)
		}
	}
	if err := profile.ValidateNetwork(p.Network); err != nil {
		return err
	}
	if p.MaxSlots < 0 {
		return errors.New("max_slots must be >= 0")
	}
	if p.DefaultTTLSeconds < 0 || p.MaxTTLSeconds < 0 {
		return errors.New("ttl_seconds limits must be >= 0")
	}
	if p.DefaultTTLSeconds > 0 && p.MaxTTLSeconds > 0 && p.DefaultTTLSeconds > p.MaxTTLSeconds {
		return fmt.Errorf("default_ttl_seconds (%d) exceeds max_ttl_seconds (%d)", p.DefaultTTLSeconds, p.MaxTTLSeconds)
	}
	if p.DefaultEvidenceTTLSeconds < 0 || p.MaxEvidenceTTLSeconds < 0 {
		return errors.New("evidence_ttl_seconds limits must be >= 0")
	}
	if p.DefaultEvidenceTTLSeconds > 0 && p.MaxEvidenceTTLSeconds > 0 && p.DefaultEvidenceTTLSeconds > p.MaxEvidenceTTLSeconds {
		return fmt.Errorf("default_evidence_ttl_seconds (%d) exceeds max_evidence_ttl_seconds (%d)", p.DefaultEvidenceTTLSeconds, p.MaxEvidenceTTLSeconds)
	}
	if c := p.Cache; c.MaxBytes < 0 || c.MaxAgeSeconds < 0 || c.MaxAgeSeconds > maxCacheAgeSeconds || c.MinFreePercent < 0 || c.MinFreePercent > 99 {
		return fmt.Errorf("cache limits must be >= 0, with max_age_seconds up to %d and min_free_percent up to 99", maxCacheAgeSeconds)
	}
	if p.Run.MaxConcurrent < 0 || p.Run.MaxTimeoutSeconds < 0 {
		return errors.New("run limits must be >= 0")
	}
	if err := p.Run.Resources.Validate(); err != nil {
		return fmt.Errorf("run: %w", err)
	}
	if p.Send != nil {
		if len(p.Send.Hosts) == 0 || len(p.Send.Projects) == 0 {
			return errors.New("send needs hosts and projects")
		}
		for _, pattern := range p.Send.Projects {
			if _, err := path.Match(pattern, ""); err != nil {
				return fmt.Errorf("send project %q: %w", pattern, err)
			}
		}
	}
	return p.Resources.Validate()
}
