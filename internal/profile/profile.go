package profile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// SupportedVersion is the only profile contract version supported by this build.
const SupportedVersion = 1

// DefaultFilename is the conventional profile filename inside a profile directory.
const DefaultFilename = "kottos.profile.json"

var (
	// ErrUnsupportedVersion indicates the profile declares an unsupported contract version.
	ErrUnsupportedVersion = errors.New("unsupported profile version")
	// ErrInvalidProfile indicates the profile failed schema or field validation.
	ErrInvalidProfile = errors.New("invalid profile")
	// ErrNotFound indicates the requested profile file or reference could not be found.
	ErrNotFound = errors.New("profile not found")
)

var validNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Healthcheck describes an optional HTTP readiness probe for a local environment.
type Healthcheck struct {
	Path           string `json:"path"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

// Profile is the v1 template contract for starting a local Kottos environment.
type Profile struct {
	Version     int               `json:"version"`
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Command     []string          `json:"command"`
	Workdir     string            `json:"workdir,omitempty"`
	PortEnv     string            `json:"port_env,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	Healthcheck *Healthcheck      `json:"healthcheck,omitempty"`

	// SourcePath is the resolved absolute path of the loaded profile file.
	SourcePath string `json:"-"`
	// ResolvedWorkdir is the absolute working directory for executing Command.
	ResolvedWorkdir string `json:"-"`
	// Channel is the optional @channel suffix from a profile reference (e.g. "latest").
	Channel string `json:"-"`
}

type versionHeader struct {
	Version *int `json:"version"`
}

// Parse decodes and validates a v1 profile from JSON bytes.
func Parse(data []byte) (*Profile, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("%w: empty profile document", ErrInvalidProfile)
	}

	var header versionHeader
	if err := json.Unmarshal(data, &header); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidProfile, err)
	}
	if header.Version == nil {
		return nil, fmt.Errorf("%w: missing required field \"version\" (supported: %d)", ErrInvalidProfile, SupportedVersion)
	}
	if *header.Version != SupportedVersion {
		return nil, fmt.Errorf("%w: got %d (supported: %d)", ErrUnsupportedVersion, *header.Version, SupportedVersion)
	}

	var p Profile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidProfile, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("%w: unexpected trailing data after JSON object", ErrInvalidProfile)
	}

	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Validate checks semantic invariants of a parsed Profile.
func (p *Profile) Validate() error {
	if p.Version != SupportedVersion {
		return fmt.Errorf("%w: got %d (supported: %d)", ErrUnsupportedVersion, p.Version, SupportedVersion)
	}
	if !validNameRe.MatchString(p.Name) {
		return fmt.Errorf("%w: name %q must match %s", ErrInvalidProfile, p.Name, validNameRe.String())
	}
	if len(p.Command) == 0 || strings.TrimSpace(p.Command[0]) == "" {
		return fmt.Errorf("%w: command must contain at least an executable", ErrInvalidProfile)
	}
	if p.PortEnv != "" && strings.ContainsAny(p.PortEnv, "=\x00 \t\n\r") {
		return fmt.Errorf("%w: port_env %q is not a valid environment variable name", ErrInvalidProfile, p.PortEnv)
	}
	for k := range p.Env {
		if k == "" || strings.ContainsAny(k, "=\x00") {
			return fmt.Errorf("%w: invalid environment variable key %q", ErrInvalidProfile, k)
		}
	}
	if p.Healthcheck != nil {
		if !strings.HasPrefix(p.Healthcheck.Path, "/") {
			return fmt.Errorf("%w: healthcheck.path %q must start with '/'", ErrInvalidProfile, p.Healthcheck.Path)
		}
		if p.Healthcheck.TimeoutSeconds < 0 {
			return fmt.Errorf("%w: healthcheck.timeout_seconds must be >= 0", ErrInvalidProfile)
		}
	}
	return nil
}

// EffectivePortEnv returns the configured port environment variable name or "PORT".
func (p *Profile) EffectivePortEnv() string {
	if p.PortEnv != "" {
		return p.PortEnv
	}
	return "PORT"
}

// LoadFile reads, parses, and resolves paths for a profile JSON file.
func LoadFile(path string) (*Profile, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve profile path: %w", err)
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, path)
		}
		return nil, fmt.Errorf("read profile %s: %w", path, err)
	}
	p, err := Parse(data)
	if err != nil {
		return nil, err
	}
	p.SourcePath = absPath
	baseDir := filepath.Dir(absPath)
	if p.Workdir == "" {
		p.ResolvedWorkdir = baseDir
	} else if filepath.IsAbs(p.Workdir) {
		p.ResolvedWorkdir = p.Workdir
	} else {
		p.ResolvedWorkdir = filepath.Clean(filepath.Join(baseDir, p.Workdir))
	}
	return p, nil
}

// Resolve locates a profile from a file path, directory path, or name[@channel] reference.
func Resolve(target string, searchDirs []string) (*Profile, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, fmt.Errorf("%w: empty profile target", ErrInvalidProfile)
	}

	if info, err := os.Stat(target); err == nil {
		if info.IsDir() {
			return LoadFile(filepath.Join(target, DefaultFilename))
		}
		return LoadFile(target)
	}

	name, channel, hasChannel := strings.Cut(target, "@")
	if hasChannel && strings.TrimSpace(channel) == "" {
		return nil, fmt.Errorf("%w: empty channel in profile reference %q", ErrInvalidProfile, target)
	}

	if !strings.ContainsAny(name, `/\`) {
		for _, dir := range searchDirs {
			candidates := []string{
				filepath.Join(dir, name, DefaultFilename),
				filepath.Join(dir, name+".profile.json"),
				filepath.Join(dir, name+".json"),
			}
			for _, candidate := range candidates {
				if _, err := os.Stat(candidate); err == nil {
					p, err := LoadFile(candidate)
					if err != nil {
						return nil, err
					}
					p.Channel = channel
					return p, nil
				}
			}
		}
	}

	return nil, fmt.Errorf("%w: %q", ErrNotFound, target)
}
