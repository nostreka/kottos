package profile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseValidProfile(t *testing.T) {
	raw := []byte(`{
		"version": 1,
		"name": "hello-app",
		"description": "Example app",
		"command": ["go", "run", "."],
		"workdir": ".",
		"port_env": "APP_PORT",
		"env": {"FOO": "bar"},
		"healthcheck": {"path": "/healthz", "timeout_seconds": 10}
	}`)

	p, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}
	if p.Version != 1 || p.Name != "hello-app" || p.EffectivePortEnv() != "APP_PORT" {
		t.Fatalf("unexpected parsed profile: %+v", p)
	}
	if p.Healthcheck == nil || p.Healthcheck.Path != "/healthz" || p.Healthcheck.TimeoutSeconds != 10 {
		t.Fatalf("unexpected healthcheck: %+v", p.Healthcheck)
	}
}

func TestParseRejectsUnsupportedVersion(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "future version with unknown fields",
			raw:  `{"version": 2, "name": "hello-app", "future_field": true, "command": ["echo", "hi"]}`,
		},
		{
			name: "zero version",
			raw:  `{"version": 0, "name": "hello-app", "command": ["echo", "hi"]}`,
		},
		{
			name: "negative version",
			raw:  `{"version": -1, "name": "hello-app", "command": ["echo", "hi"]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.raw))
			if !errors.Is(err, ErrUnsupportedVersion) {
				t.Fatalf("expected ErrUnsupportedVersion, got: %v", err)
			}
			if !strings.Contains(err.Error(), "supported: 1") {
				t.Fatalf("expected clear supported version hint in error, got: %v", err)
			}
		})
	}
}

func TestParseRejectsInvalidProfiles(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: ""},
		{name: "missing version", raw: `{"name":"app","command":["echo"]}`},
		{name: "unknown field", raw: `{"version":1,"name":"app","command":["echo"],"extra":1}`},
		{name: "bad name", raw: `{"version":1,"name":"Bad Name!","command":["echo"]}`},
		{name: "empty command", raw: `{"version":1,"name":"app","command":[]}`},
		{name: "bad healthcheck path", raw: `{"version":1,"name":"app","command":["echo"],"healthcheck":{"path":"healthz"}}`},
		{name: "trailing json", raw: `{"version":1,"name":"app","command":["echo"]}{}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.raw))
			if !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("expected ErrInvalidProfile, got: %v", err)
			}
		})
	}
}

func TestResolveByPathDirAndName(t *testing.T) {
	root := t.TempDir()
	appDir := filepath.Join(root, "examples", "demo")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(appDir, DefaultFilename)
	if err := os.WriteFile(profilePath, []byte(`{"version":1,"name":"demo","command":["echo","ok"]}`), 0o644); err != nil {
		t.Fatal(err)
	}

	p1, err := Resolve(profilePath, nil)
	if err != nil {
		t.Fatalf("Resolve(file) failed: %v", err)
	}
	if p1.ResolvedWorkdir != appDir {
		t.Fatalf("expected workdir %q, got %q", appDir, p1.ResolvedWorkdir)
	}

	p2, err := Resolve(appDir, nil)
	if err != nil {
		t.Fatalf("Resolve(dir) failed: %v", err)
	}
	if p2.SourcePath != profilePath {
		t.Fatalf("expected source %q, got %q", profilePath, p2.SourcePath)
	}

	p3, err := Resolve("demo@latest", []string{filepath.Join(root, "examples")})
	if err != nil {
		t.Fatalf("Resolve(name@channel) failed: %v", err)
	}
	if p3.Channel != "latest" || p3.Name != "demo" {
		t.Fatalf("unexpected resolved ref: %+v", p3)
	}

	if _, err := Resolve("missing", []string{filepath.Join(root, "examples")}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got: %v", err)
	}
}

func TestParseRejectsInvalidPermissions(t *testing.T) {
	for _, permissions := range []string{
		`{"files": [{"path": ""}]}`,
		`{"files": [{"path": "data", "access": "all"}]}`,
		`{"network": "internet"}`,
		`{"tools": ["../bin/sh"]}`,
		`{"resources": {"memory_mb": -1}}`,
		`{"docker": true}`,
	} {
		_, err := Parse([]byte(`{"version": 1, "name": "app", "command": ["sh"], "permissions": ` + permissions + `}`))
		if !errors.Is(err, ErrInvalidProfile) {
			t.Errorf("permissions %s: expected ErrInvalidProfile, got %v", permissions, err)
		}
	}
}
