package profile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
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

// Network modes a profile can request and an operator policy can allow.
const (
	// NetworkLoopback gives the environment a private network with no route out.
	NetworkLoopback = "loopback"
	// NetworkHost shares the network of the host.
	NetworkHost = "host"
)

// Access modes for a requested path.
const (
	AccessRead  = "read"
	AccessWrite = "write"
)

var validNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Healthcheck describes an optional HTTP readiness probe for a local environment.
type Healthcheck struct {
	Path           string `json:"path"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

// Permissions is what the environment asks for beyond its project directory.
// It is a request: only the operator's policy can grant it.
type Permissions struct {
	Files     []FileAccess `json:"files,omitempty"`
	Network   string       `json:"network,omitempty"`
	Tools     []string     `json:"tools,omitempty"`
	Resources Resources    `json:"resources,omitzero"`
}

// FileAccess names a path, relative to the profile file or absolute.
type FileAccess struct {
	Path   string `json:"path"`
	Access string `json:"access,omitempty"`
}

// Resources holds limits for the whole environment. Zero means unspecified.
type Resources struct {
	MemoryMB  int     `json:"memory_mb,omitempty"`
	CPUs      float64 `json:"cpus,omitempty"`
	Processes int     `json:"processes,omitempty"`
}

// Validate checks requested or allowed file access.
func (f FileAccess) Validate() error {
	if f.Path == "" || strings.ContainsRune(f.Path, 0) {
		return fmt.Errorf("files path %q is not valid", f.Path)
	}
	switch f.Access {
	case "", AccessRead, AccessWrite:
		return nil
	}
	return fmt.Errorf("files access %q must be %q or %q", f.Access, AccessRead, AccessWrite)
}

// Validate checks that limits are not negative.
func (r Resources) Validate() error {
	if r.MemoryMB < 0 || r.CPUs < 0 || r.Processes < 0 {
		return errors.New("resources must be >= 0")
	}
	return nil
}

// ValidateNetwork checks a network mode; empty selects NetworkLoopback.
func ValidateNetwork(mode string) error {
	switch mode {
	case "", NetworkLoopback, NetworkHost:
		return nil
	}
	return fmt.Errorf("network %q must be %q or %q", mode, NetworkLoopback, NetworkHost)
}

func (p Permissions) validate() error {
	for _, f := range p.Files {
		if err := f.Validate(); err != nil {
			return err
		}
	}
	if err := ValidateNetwork(p.Network); err != nil {
		return err
	}
	for _, tool := range p.Tools {
		if tool == "" || tool == "." || tool == ".." || strings.ContainsAny(tool, "/\x00") {
			return fmt.Errorf("tools entry %q must be a command name without a path", tool)
		}
	}
	return p.Resources.Validate()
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
	TTLSeconds  int               `json:"ttl_seconds,omitempty"`
	Permissions Permissions       `json:"permissions,omitzero"`

	// SourcePath is the resolved absolute path of the loaded profile file.
	SourcePath string `json:"-"`
	// SHA256 is the hex-encoded SHA-256 digest of the exact bytes parsed by LoadFile.
	SHA256 string `json:"-"`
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
	for k, v := range p.Env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, 0) {
			return fmt.Errorf("%w: invalid environment variable %q", ErrInvalidProfile, k)
		}
	}
	if p.TTLSeconds < 0 {
		return fmt.Errorf("%w: ttl_seconds must be >= 0", ErrInvalidProfile)
	}
	if err := p.Permissions.validate(); err != nil {
		return fmt.Errorf("%w: permissions: %v", ErrInvalidProfile, err)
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
	sum := sha256.Sum256(data)
	p.SHA256 = hex.EncodeToString(sum[:])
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
