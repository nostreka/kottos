package redact

import (
	"bytes"
	"strings"
	"testing"
)

func TestRedactorPatternsAndLiterals(t *testing.T) {
	r := New("custom-marker-987654", "short")

	cases := []struct {
		name     string
		input    string
		forbid   string
		contains string
	}{
		{
			name:     "registered literal",
			input:    "booted with custom-marker-987654 in output",
			forbid:   "custom-marker-987654",
			contains: Placeholder,
		},
		{
			name:     "env style assignment",
			input:    "API_KEY=fake-secret-value-12345 started",
			forbid:   "fake-secret-value-12345",
			contains: "API_KEY=" + Placeholder,
		},
		{
			name:     "json field",
			input:    `{"client_secret": "my-very-secret-token", "status": "ok"}`,
			forbid:   "my-very-secret-token",
			contains: `"status": "ok"`,
		},
		{
			name:     "bearer header",
			input:    "Authorization: Bearer tok_super_secret_1234567890",
			forbid:   "tok_super_secret_1234567890",
			contains: Placeholder,
		},
		{
			name:     "url credentials",
			input:    "connecting to postgres://alice:superpass123@db.local:5432/app",
			forbid:   "superpass123",
			contains: "postgres://alice:" + Placeholder + "@db.local:5432/app",
		},
		{
			name:     "github token",
			input:    "used ghp_1234567890abcdefghij1234567890abcd",
			forbid:   "ghp_1234567890abcdefghij1234567890abcd",
			contains: Placeholder,
		},
		{
			name:     "sk token",
			input:    "key sk-test-abcdefghijklmnopqrstuvwxyz",
			forbid:   "sk-test-abcdefghijklmnopqrstuvwxyz",
			contains: Placeholder,
		},
		{
			name:     "aws key",
			input:    "aws AKIAIOSFODNN7EXAMPLE",
			forbid:   "AKIAIOSFODNN7EXAMPLE",
			contains: Placeholder,
		},
		{
			name:     "jwt",
			input:    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
			forbid:   "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
			contains: Placeholder,
		},
		{
			name:     "pem private key",
			input:    "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretdata\n-----END RSA PRIVATE KEY-----\nafter",
			forbid:   "MIIEowIBAAKCAQEAsecretdata",
			contains: "after",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := r.Text(tc.input)
			if strings.Contains(got, tc.forbid) {
				t.Fatalf("redacted output still contains %q:\n%s", tc.forbid, got)
			}
			if !strings.Contains(got, tc.contains) {
				t.Fatalf("expected output to contain %q:\n%s", tc.contains, got)
			}
		})
	}
}

func TestLineWriterStreamsAndHandlesMultiLinePEM(t *testing.T) {
	var dst bytes.Buffer
	w := NewLineWriter(&dst, New("marker-literal-xyz"))

	chunks := []string{
		"hello marker-",
		"literal-xyz\n",
		"-----BEGIN PRIVATE KEY-----\n",
		"super-secret-body-line\n",
		"-----END PRIVATE KEY-----\n",
		"SECRET_TOKEN=abc123456",
	}
	for _, chunk := range chunks {
		if _, err := w.Write([]byte(chunk)); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	out := dst.String()
	for _, forbidden := range []string{"marker-literal-xyz", "super-secret-body-line", "abc123456"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("output leaked %q:\n%s", forbidden, out)
		}
	}
	if !strings.Contains(out, "hello "+Placeholder+"\n") {
		t.Fatalf("expected redacted first line, got:\n%s", out)
	}
	if !strings.Contains(out, "SECRET_TOKEN="+Placeholder) {
		t.Fatalf("expected redacted trailing partial line, got:\n%s", out)
	}
}

func TestExtractSensitiveEnv(t *testing.T) {
	env := map[string]string{
		"APP_GREETING": "hello",
		"API_TOKEN":    "tok-123456",
		"MY_SECRET":    "sec-abcdef",
		"SIGNING_KEY":  "sig-99887766",
		"MONKEY":       "not-a-secret",
		"DEBUG_AUTH":   "true",
		"SHORT_KEY":    "abc",
	}
	got := ExtractSensitiveEnv(env)
	if len(got) != 3 || got[0] != "sec-abcdef" || got[1] != "sig-99887766" || got[2] != "tok-123456" {
		t.Fatalf("unexpected sensitive env extraction: %v", got)
	}
}

func TestLineWriterOversizedLineDoesNotSplitSecret(t *testing.T) {
	var dst bytes.Buffer
	secret := "BOUNDARY_SECRET_MARKER_12345"
	w := NewLineWriter(&dst, New(secret))

	// Place the secret directly across the 64 KiB buffer boundary.
	prefix := strings.Repeat("x", maxLineBuffer-10)
	oversized := prefix + secret + "tail-data\n"
	if _, err := w.Write([]byte(oversized)); err != nil {
		t.Fatalf("write oversized: %v", err)
	}
	if _, err := w.Write([]byte("next normal line\n")); err != nil {
		t.Fatalf("write normal: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	out := dst.String()
	for _, frag := range []string{"BOUNDARY_SECRET", "MARKER_12345", secret, "tail-data"} {
		if strings.Contains(out, frag) {
			t.Fatalf("oversized line leaked %q:\n%s", frag, out)
		}
	}
	if !strings.Contains(out, "next normal line\n") {
		t.Fatalf("expected normal line after oversized line, got:\n%s", out)
	}
}

func TestLineWriterMultiLineSecret(t *testing.T) {
	var dst bytes.Buffer
	r := New("first-part-771\nsecond-part-772")
	w := NewLineWriter(&dst, r)

	if _, err := w.Write([]byte("line1: first-part-771\nline2: second-part-772\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	out := dst.String()
	for _, part := range []string{"first-part-771", "second-part-772"} {
		if strings.Contains(out, part) {
			t.Fatalf("multi-line secret part %q leaked:\n%s", part, out)
		}
	}
}
