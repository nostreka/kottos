// Package redact removes secrets and credentials from logs, error messages, and
// evidence reports before they are stored or returned.
package redact

import (
	"bytes"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Placeholder replaces any detected secret value.
const Placeholder = "[REDACTED]"

var (
	pemBlockRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	pemBeginRe = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	pemEndRe   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY-----`)

	urlCredsRe = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^:@/\s]+):([^@/\s]+)@`)
	authHdrRe  = regexp.MustCompile(`(?i)(\bauthorization\s*[:=]\s*(?:bearer|basic|token)\s+)([^\s"',;]+)`)
	bearerRe   = regexp.MustCompile(`(?i)(\bbearer\s+)([A-Za-z0-9._~+/=-]{8,})`)

	jsonKVRe = regexp.MustCompile(`(?i)("(?:[^"\\]*(?:secret|token|password|passwd|api[_-]?key|apikey|private[_-]?key|access[_-]?key|credential|authorization|_key)[^"\\]*)"\s*:\s*)"([^"\\]*(?:\\.[^"\\]*)*)"`)
	kvRe     = regexp.MustCompile(`(?i)(\b[A-Za-z0-9_.-]*(?:secret|token|password|passwd|pwd|api[_-]?key|apikey|private[_-]?key|access[_-]?key|credential|_key)[A-Za-z0-9_.-]*\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}"'&]+)`)

	knownTokenPatterns = []*regexp.Regexp{
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9_]{20,}\b`),
		regexp.MustCompile(`\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b`),
		regexp.MustCompile(`\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b`),
		regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
		regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{16,}\b`),
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
	}

	sensitiveKeyParts = []string{
		"SECRET",
		"TOKEN",
		"PASSWORD",
		"PASSWD",
		"API_KEY",
		"APIKEY",
		"PRIVATE_KEY",
		"ACCESS_KEY",
		"AUTH",
		"CREDENTIAL",
		"COOKIE",
	}
)

// Redactor replaces known secret literals and common secret patterns with Placeholder.
type Redactor struct {
	literals []string
}

// New constructs a Redactor that redacts the given literal values in addition
// to built-in secret patterns. Multi-line secrets also register each non-empty
// line so line-oriented streaming redactors cannot leak individual lines.
func New(secrets ...string) *Redactor {
	seen := make(map[string]struct{}, len(secrets))
	var literals []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if len(s) < 4 {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		literals = append(literals, s)
	}
	for _, s := range secrets {
		add(s)
		if strings.ContainsAny(s, "\r\n") {
			normalized := strings.ReplaceAll(s, "\r\n", "\n")
			for _, line := range strings.Split(normalized, "\n") {
				add(line)
			}
		}
	}
	sort.Slice(literals, func(i, j int) bool {
		if len(literals[i]) != len(literals[j]) {
			return len(literals[i]) > len(literals[j])
		}
		return literals[i] < literals[j]
	})
	return &Redactor{literals: literals}
}

// IsSensitiveKey reports whether an environment variable or field name likely holds a secret.
func IsSensitiveKey(name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if upper == "KEY" || strings.HasSuffix(upper, "_KEY") {
		return true
	}
	for _, part := range sensitiveKeyParts {
		if strings.Contains(upper, part) {
			return true
		}
	}
	return false
}

// ExtractSensitiveEnv returns values from env whose keys look like secrets.
func ExtractSensitiveEnv(env map[string]string) []string {
	var secrets []string
	for k, v := range env {
		if !IsSensitiveKey(k) {
			continue
		}
		trimmed := strings.TrimSpace(v)
		if len(trimmed) < 4 {
			continue
		}
		lower := strings.ToLower(trimmed)
		if lower == "true" || lower == "false" || lower == "none" || lower == "null" {
			continue
		}
		secrets = append(secrets, trimmed)
	}
	sort.Strings(secrets)
	return secrets
}

// Text returns s with all matching secret literals and patterns replaced by Placeholder.
func (r *Redactor) Text(s string) string {
	if s == "" {
		return s
	}
	out := s
	if r != nil {
		for _, lit := range r.literals {
			if strings.Contains(out, lit) {
				out = strings.ReplaceAll(out, lit, Placeholder)
			}
		}
	}

	out = pemBlockRe.ReplaceAllString(out, Placeholder)
	out = urlCredsRe.ReplaceAllString(out, "${1}:"+Placeholder+"@")
	out = authHdrRe.ReplaceAllString(out, "${1}"+Placeholder)
	out = bearerRe.ReplaceAllString(out, "${1}"+Placeholder)
	out = jsonKVRe.ReplaceAllString(out, `${1}"`+Placeholder+`"`)
	out = kvRe.ReplaceAllString(out, "${1}"+Placeholder)
	for _, re := range knownTokenPatterns {
		out = re.ReplaceAllString(out, Placeholder)
	}
	return out
}

const maxLineBuffer = 64 * 1024

// LineWriter buffers writes line-by-line, redacts each line, and forwards it to dst.
// Lines exceeding maxLineBuffer are omitted in full so secrets cannot be split
// across a buffer boundary. It is safe for concurrent writes.
type LineWriter struct {
	mu         sync.Mutex
	dst        io.Writer
	redactor   *Redactor
	buf        bytes.Buffer
	inPEM      bool
	discarding bool
}

// NewLineWriter wraps dst so secrets are redacted before bytes are written.
func NewLineWriter(dst io.Writer, r *Redactor) *LineWriter {
	if r == nil {
		r = New()
	}
	return &LineWriter{dst: dst, redactor: r}
}

// Write implements io.Writer.
func (w *LineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	total := len(p)
	for len(p) > 0 {
		idx := bytes.IndexByte(p, '\n')
		if w.discarding {
			if idx >= 0 {
				w.discarding = false
				p = p[idx+1:]
				continue
			}
			return total, nil
		}
		if idx >= 0 {
			chunk := p[:idx+1]
			p = p[idx+1:]
			if w.buf.Len()+len(chunk) > maxLineBuffer {
				w.buf.Reset()
				if err := w.writeOversizedLocked(); err != nil {
					return total - len(p), err
				}
				continue
			}
			w.buf.Write(chunk)
			if err := w.flushLocked(); err != nil {
				return total - len(p), err
			}
			continue
		}
		if w.buf.Len()+len(p) >= maxLineBuffer {
			w.buf.Reset()
			w.discarding = true
			if err := w.writeOversizedLocked(); err != nil {
				return total, err
			}
			return total, nil
		}
		w.buf.Write(p)
		p = nil
	}
	return total, nil
}

func (w *LineWriter) writeOversizedLocked() error {
	if w.inPEM {
		return nil
	}
	_, err := io.WriteString(w.dst, Placeholder+" (line omitted: exceeded buffer limit)\n")
	return err
}

// Close flushes any buffered partial line. It does not close the underlying writer.
func (w *LineWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.flushLocked()
}

func (w *LineWriter) flushLocked() error {
	if w.buf.Len() == 0 {
		return nil
	}
	line := w.buf.String()
	w.buf.Reset()

	if w.inPEM {
		if pemEndRe.MatchString(line) {
			w.inPEM = false
		}
		return nil
	}
	if pemBeginRe.MatchString(line) {
		if !pemEndRe.MatchString(line) {
			w.inPEM = true
		}
		suffix := ""
		if strings.HasSuffix(line, "\n") {
			suffix = "\n"
		}
		_, err := io.WriteString(w.dst, Placeholder+suffix)
		return err
	}

	redacted := w.redactor.Text(line)
	_, err := io.WriteString(w.dst, redacted)
	return err
}
