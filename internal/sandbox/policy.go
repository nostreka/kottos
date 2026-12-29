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
	"path/filepath"
	"strings"

	"github.com/nostreka/kottos/internal/profile"
)

// PolicyVersion is the only supported policy version.
const PolicyVersion = 1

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

	// SourcePath is the resolved path of the loaded file.
	SourcePath string `json:"-"`
}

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
	return p.Resources.Validate()
}
