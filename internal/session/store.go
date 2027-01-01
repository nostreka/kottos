package session

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/nostreka/kottos/internal/profile"
	_ "modernc.org/sqlite"
)

const schemaSQL = `
CREATE TABLE IF NOT EXISTS sessions (
	id                  TEXT PRIMARY KEY,
	slot                INTEGER,
	state               TEXT NOT NULL,
	owner               TEXT NOT NULL,
	profile_name        TEXT NOT NULL,
	profile_version     INTEGER NOT NULL,
	profile_channel     TEXT NOT NULL DEFAULT '',
	profile_path        TEXT NOT NULL,
	work_dir            TEXT NOT NULL DEFAULT '',
	volume_dir          TEXT NOT NULL DEFAULT '',
	network             TEXT NOT NULL DEFAULT 'loopback',
	overlay             TEXT NOT NULL DEFAULT '',
	request_id          TEXT NOT NULL UNIQUE,
	close_request_id    TEXT NOT NULL DEFAULT '',
	pid                 INTEGER NOT NULL DEFAULT 0,
	pgid                INTEGER NOT NULL DEFAULT 0,
	boot_id             TEXT NOT NULL DEFAULT '',
	process_start_ticks INTEGER NOT NULL DEFAULT 0,
	port                INTEGER NOT NULL DEFAULT 0,
	endpoint            TEXT NOT NULL DEFAULT '',
	log_path            TEXT NOT NULL DEFAULT '',
	ttl_seconds         INTEGER NOT NULL DEFAULT 0,
	expires_at          TEXT NOT NULL DEFAULT '',
	memory_mb           INTEGER NOT NULL DEFAULT 0,
	cpus                REAL NOT NULL DEFAULT 0,
	processes           INTEGER NOT NULL DEFAULT 0,
	created_at           TEXT NOT NULL,
	updated_at           TEXT NOT NULL,
	closed_at            TEXT NOT NULL DEFAULT '',
	kottos_version       TEXT NOT NULL DEFAULT '',
	profile_sha256       TEXT NOT NULL DEFAULT '',
	overlay_sha256       TEXT NOT NULL DEFAULT '',
	artifacts_dir        TEXT NOT NULL DEFAULT '',
	ready_at             TEXT NOT NULL DEFAULT '',
	outcome              TEXT NOT NULL DEFAULT '',
	summary              TEXT NOT NULL DEFAULT '',
	evidence_ttl_seconds     INTEGER NOT NULL DEFAULT 0,
	evidence_ttl_ms          INTEGER NOT NULL DEFAULT 0,
	max_evidence_ttl_seconds INTEGER NOT NULL DEFAULT 0,
	evidence_expires_at      TEXT NOT NULL DEFAULT '',
	evidence_expired         INTEGER NOT NULL DEFAULT 0,
	image_id                 TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_active_slot
	ON sessions(slot) WHERE slot IS NOT NULL;
`

const sessionColumns = `
	id, slot, state, owner, profile_name, profile_version, profile_channel, profile_path,
	work_dir, volume_dir, network, overlay, request_id, close_request_id,
	pid, pgid, boot_id, process_start_ticks, port, endpoint, log_path,
	ttl_seconds, expires_at, memory_mb, cpus, processes,
	created_at, updated_at, closed_at,
	kottos_version, profile_sha256, overlay_sha256, artifacts_dir,
	ready_at, outcome, summary, evidence_ttl_seconds, evidence_ttl_ms, max_evidence_ttl_seconds,
	evidence_expires_at, evidence_expired, image_id
`

type store struct {
	db         *sql.DB
	imagesDir  string
	uploadsDir string
	cachesDir  string
}

func openStore(dbPath string) (*store, error) {
	dsn := "file:" + url.PathEscape(dbPath) + "?_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}
	db.SetMaxOpenConns(1)

	err = retryBusy(context.Background(), func() error {
		var mode string
		if err := db.QueryRow("PRAGMA journal_mode;").Scan(&mode); err != nil {
			return err
		}
		if !strings.EqualFold(mode, "wal") {
			if _, err := db.Exec("PRAGMA journal_mode = WAL;"); err != nil {
				return err
			}
		}
		if _, err := db.Exec(schemaSQL + imagesSchemaSQL + cachesSchemaSQL); err != nil {
			return err
		}
		return migrateSchema(db)
	})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize sqlite store: %w", err)
	}

	stateDir := filepath.Dir(dbPath)
	return &store{
		db:         db,
		imagesDir:  filepath.Join(stateDir, "images"),
		uploadsDir: filepath.Join(stateDir, "uploads"),
		cachesDir:  filepath.Join(stateDir, "caches"),
	}, nil
}

func isSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "SQLITE_BUSY") ||
		strings.Contains(msg, "SQLITE_LOCKED") ||
		strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database table is locked")
}

func retryBusy(ctx context.Context, fn func() error) error {
	deadline := time.Now().Add(5 * time.Second)
	delay := 15 * time.Millisecond
	for {
		err := fn()
		if err == nil || !isSQLiteBusy(err) || time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		if delay < 100*time.Millisecond {
			delay += 10 * time.Millisecond
		}
	}
}

func (s *store) close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// immediate runs fn in a transaction that holds the write lock from the start.
// It can run fn again when the database is busy.
func (s *store) immediate(ctx context.Context, fn func(*sql.Conn) error) error {
	return retryBusy(ctx, func() error {
		conn, err := s.db.Conn(ctx)
		if err != nil {
			return err
		}
		defer conn.Close()
		if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			return err
		}
		err = fn(conn)
		if err == nil {
			_, err = conn.ExecContext(ctx, "COMMIT")
		}
		if err != nil {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
		return err
	})
}

type reserveResult struct {
	Session Session
	Reused  bool
}

func (s *store) reserveSlot(ctx context.Context, candidate Session, maxSlots int) (reserveResult, error) {
	var result reserveResult
	err := retryBusy(ctx, func() error {
		var err error
		result, err = s.reserveSlotOnce(ctx, candidate, maxSlots)
		return err
	})
	return result, err
}

func (s *store) reserveSlotOnce(ctx context.Context, candidate Session, maxSlots int) (reserveResult, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return reserveResult{}, fmt.Errorf("acquire db connection: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return reserveResult{}, fmt.Errorf("begin slot reservation: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
	}()

	row := conn.QueryRowContext(ctx, "SELECT "+sessionColumns+" FROM sessions WHERE request_id = ?", candidate.RequestID)
	existing, err := scanSession(row)
	if err == nil {
		// A repeated request for name@latest keeps its session after a promotion.
		sameImageRef := existing.ImageID != "" && candidate.ImageID != "" && existing.ProfileChannel == candidate.ProfileChannel
		if existing.ProfileName == candidate.ProfileName &&
			(existing.ProfilePath == candidate.ProfilePath || sameImageRef) &&
			s.sameOverlay(existing.Overlay, candidate.Overlay) {
			switch existing.State {
			case StateRunning:
				return reserveResult{Session: existing, Reused: true}, nil
			case StateStarting:
				return reserveResult{}, fmt.Errorf("%w: %s", ErrSessionStarting, existing.ID)
			}
		}
		return reserveResult{}, fmt.Errorf("%w: request_id %q is already associated with session %s (state=%s)", ErrRequestIDConflict, candidate.RequestID, existing.ID, existing.State)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return reserveResult{}, fmt.Errorf("lookup request_id: %w", err)
	}

	if candidate.ImageID != "" {
		// A cleanup may have removed the image since it was resolved.
		if _, err := s.findImage(ctx, conn, candidate.ProfileName, candidate.ImageID); err != nil {
			return reserveResult{}, err
		}
	}

	rows, err := conn.QueryContext(ctx, "SELECT slot FROM sessions WHERE slot IS NOT NULL ORDER BY slot ASC")
	if err != nil {
		return reserveResult{}, fmt.Errorf("query occupied slots: %w", err)
	}
	occupied := make(map[int]bool)
	for rows.Next() {
		var slot int
		if err := rows.Scan(&slot); err != nil {
			_ = rows.Close()
			return reserveResult{}, fmt.Errorf("scan occupied slot: %w", err)
		}
		occupied[slot] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return reserveResult{}, fmt.Errorf("iterate occupied slots: %w", err)
	}
	_ = rows.Close()

	chosen := 0
	if len(occupied) < maxSlots {
		for slot := 1; slot <= maxSlots; slot++ {
			if !occupied[slot] {
				chosen = slot
				break
			}
		}
	}
	if chosen == 0 {
		return reserveResult{}, fmt.Errorf("%w: all %d slots are in use", ErrBusy, maxSlots)
	}

	candidate.Slot = chosen
	if err := upsertSessionExec(ctx, conn, candidate); err != nil {
		return reserveResult{}, fmt.Errorf("insert reserved session: %w", err)
	}

	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return reserveResult{}, fmt.Errorf("commit slot reservation: %w", err)
	}
	committed = true
	return reserveResult{Session: candidate}, nil
}

func (s *store) importLegacySessions(ctx context.Context, legacy []Session, isAlive func(Session) bool) error {
	if len(legacy) == 0 {
		return nil
	}
	return retryBusy(ctx, func() error {
		conn, err := s.db.Conn(ctx)
		if err != nil {
			return fmt.Errorf("acquire db connection: %w", err)
		}
		defer conn.Close()

		if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			return fmt.Errorf("begin legacy import: %w", err)
		}
		committed := false
		defer func() {
			if !committed {
				_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
			}
		}()

		rows, err := conn.QueryContext(ctx, "SELECT slot FROM sessions WHERE slot IS NOT NULL")
		if err != nil {
			return fmt.Errorf("query occupied slots for legacy import: %w", err)
		}
		occupied := make(map[int]bool)
		for rows.Next() {
			var slot int
			if err := rows.Scan(&slot); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan occupied slot for legacy import: %w", err)
			}
			occupied[slot] = true
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate occupied slots for legacy import: %w", err)
		}
		_ = rows.Close()

		now := time.Now().UTC()
		for _, sess := range legacy {
			if strings.TrimSpace(sess.ID) == "" {
				continue
			}
			var exists int
			err := conn.QueryRowContext(ctx, "SELECT 1 FROM sessions WHERE id = ?", sess.ID).Scan(&exists)
			if err == nil {
				continue
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("check legacy session %s: %w", sess.ID, err)
			}

			if strings.TrimSpace(sess.RequestID) == "" {
				sess.RequestID = "legacy_" + sess.ID
			} else {
				var reqExists int
				if err := conn.QueryRowContext(ctx, "SELECT 1 FROM sessions WHERE request_id = ?", sess.RequestID).Scan(&reqExists); err == nil {
					sess.RequestID = "legacy_" + sess.ID
				} else if !errors.Is(err, sql.ErrNoRows) {
					return fmt.Errorf("check legacy request_id %s: %w", sess.RequestID, err)
				}
			}

			if sess.Network == "" {
				sess.Network = profile.NetworkLoopback
			}
			if sess.CreatedAt.IsZero() {
				sess.CreatedAt = now
			}
			if sess.UpdatedAt.IsZero() {
				sess.UpdatedAt = sess.CreatedAt
			}

			if sess.State == StateRunning {
				if isAlive != nil && isAlive(sess) {
					slot := 1
					for occupied[slot] {
						slot++
					}
					sess.Slot = slot
					occupied[slot] = true
				} else {
					sess.State = StateStopped
					sess.Slot = 0
					sess.UpdatedAt = now
				}
			} else {
				sess.Slot = 0
			}

			if err := upsertSessionExec(ctx, conn, sess); err != nil {
				return fmt.Errorf("import legacy session %s: %w", sess.ID, err)
			}
		}

		if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
			return fmt.Errorf("commit legacy import: %w", err)
		}
		committed = true
		return nil
	})
}

// saveSession replaces the record of sess if its stored state is still from. It
// reports false when another process has changed or removed the record.
func (s *store) saveSession(sess Session, from State) (bool, error) {
	ctx := context.Background()
	saved := false
	err := retryBusy(ctx, func() error {
		conn, err := s.db.Conn(ctx)
		if err != nil {
			return fmt.Errorf("acquire db connection: %w", err)
		}
		defer conn.Close()

		if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			return fmt.Errorf("begin save session: %w", err)
		}
		committed := false
		defer func() {
			if !committed {
				_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
			}
		}()

		var state string
		err = conn.QueryRowContext(ctx, "SELECT state FROM sessions WHERE id = ?", sess.ID).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && State(state) != from) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("check session state: %w", err)
		}
		if err := upsertSessionExec(ctx, conn, sess); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
			return fmt.Errorf("commit save session: %w", err)
		}
		committed = true
		saved = true
		return nil
	})
	return saved, err
}

// deleteStarting removes the record of a session that never finished starting.
func (s *store) deleteStarting(id string) error {
	return retryBusy(context.Background(), func() error {
		_, err := s.db.Exec("DELETE FROM sessions WHERE id = ? AND state = ?", id, string(StateStarting))
		return err
	})
}

func (s *store) getSession(id string) (*Session, error) {
	if strings.TrimSpace(id) == "" || strings.ContainsAny(id, `/\`) {
		return nil, fmt.Errorf("%w: %q", ErrSessionNotFound, id)
	}
	row := s.db.QueryRow("SELECT "+sessionColumns+" FROM sessions WHERE id = ?", id)
	sess, err := scanSession(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: %q", ErrSessionNotFound, id)
		}
		return nil, fmt.Errorf("read session %s: %w", id, err)
	}
	return &sess, nil
}

func (s *store) listSessions() ([]Session, error) {
	rows, err := s.db.Query("SELECT " + sessionColumns + " FROM sessions ORDER BY created_at DESC, id ASC")
	if err != nil {
		return nil, fmt.Errorf("query sessions: %w", err)
	}
	defer rows.Close()

	var sessions []Session
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, fmt.Errorf("scan session: %w", err)
		}
		sessions = append(sessions, sess)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sessions: %w", err)
	}
	return sessions, nil
}

func upsertSessionExec(ctx context.Context, conn *sql.Conn, sess Session) error {
	var slotVal sql.NullInt64
	if sess.Slot > 0 {
		slotVal = sql.NullInt64{Int64: int64(sess.Slot), Valid: true}
	}

	expiresAt := ""
	if sess.ExpiresAt != nil {
		expiresAt = sess.ExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	closedAt := ""
	if sess.ClosedAt != nil {
		closedAt = sess.ClosedAt.UTC().Format(time.RFC3339Nano)
	}
	readyAt := ""
	if sess.ReadyAt != nil {
		readyAt = sess.ReadyAt.UTC().Format(time.RFC3339Nano)
	}
	evidenceExpiresAt := ""
	if sess.EvidenceExpiresAt != nil {
		evidenceExpiresAt = sess.EvidenceExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	evidenceExpired := 0
	if sess.EvidenceExpired {
		evidenceExpired = 1
	}

	var memMB, procs int
	var cpus float64
	if sess.Limits != nil {
		memMB = sess.Limits.MemoryMB
		cpus = sess.Limits.CPUs
		procs = sess.Limits.Processes
	}

	_, err := conn.ExecContext(ctx, `
INSERT INTO sessions (
	id, slot, state, owner, profile_name, profile_version, profile_channel, profile_path,
	work_dir, volume_dir, network, overlay, request_id, close_request_id,
	pid, pgid, boot_id, process_start_ticks, port, endpoint, log_path,
	ttl_seconds, expires_at, memory_mb, cpus, processes,
	created_at, updated_at, closed_at,
	kottos_version, profile_sha256, overlay_sha256, artifacts_dir,
	ready_at, outcome, summary, evidence_ttl_seconds, evidence_ttl_ms, max_evidence_ttl_seconds,
	evidence_expires_at, evidence_expired, image_id
) VALUES (
	?, ?, ?, ?, ?, ?, ?, ?,
	?, ?, ?, ?, ?, ?,
	?, ?, ?, ?, ?, ?, ?,
	?, ?, ?, ?, ?,
	?, ?, ?,
	?, ?, ?, ?,
	?, ?, ?, ?, ?, ?,
	?, ?, ?
) ON CONFLICT(id) DO UPDATE SET
	slot = excluded.slot,
	state = excluded.state,
	owner = excluded.owner,
	profile_name = excluded.profile_name,
	profile_version = excluded.profile_version,
	profile_channel = excluded.profile_channel,
	profile_path = excluded.profile_path,
	work_dir = excluded.work_dir,
	volume_dir = excluded.volume_dir,
	network = excluded.network,
	overlay = excluded.overlay,
	request_id = excluded.request_id,
	close_request_id = excluded.close_request_id,
	pid = excluded.pid,
	pgid = excluded.pgid,
	boot_id = excluded.boot_id,
	process_start_ticks = excluded.process_start_ticks,
	port = excluded.port,
	endpoint = excluded.endpoint,
	log_path = excluded.log_path,
	ttl_seconds = excluded.ttl_seconds,
	expires_at = excluded.expires_at,
	memory_mb = excluded.memory_mb,
	cpus = excluded.cpus,
	processes = excluded.processes,
	created_at = excluded.created_at,
	updated_at = excluded.updated_at,
	closed_at = excluded.closed_at,
	kottos_version = excluded.kottos_version,
	profile_sha256 = excluded.profile_sha256,
	overlay_sha256 = excluded.overlay_sha256,
	artifacts_dir = excluded.artifacts_dir,
	ready_at = excluded.ready_at,
	outcome = excluded.outcome,
	summary = excluded.summary,
	evidence_ttl_seconds = excluded.evidence_ttl_seconds,
	evidence_ttl_ms = excluded.evidence_ttl_ms,
	max_evidence_ttl_seconds = excluded.max_evidence_ttl_seconds,
	evidence_expires_at = excluded.evidence_expires_at,
	evidence_expired = excluded.evidence_expired,
	image_id = excluded.image_id
`,
		sess.ID, slotVal, string(sess.State), sess.Owner, sess.ProfileName, sess.ProfileVersion, sess.ProfileChannel, sess.ProfilePath,
		sess.WorkDir, sess.VolumeDir, sess.Network, sess.Overlay, sess.RequestID, sess.CloseRequestID,
		sess.PID, sess.PGID, sess.BootID, int64(sess.ProcessStartTicks), sess.Port, sess.Endpoint, sess.LogPath,
		sess.TTLSeconds, expiresAt, memMB, cpus, procs,
		sess.CreatedAt.UTC().Format(time.RFC3339Nano), sess.UpdatedAt.UTC().Format(time.RFC3339Nano), closedAt,
		sess.KottosVersion, sess.ProfileSHA256, sess.OverlaySHA256, sess.ArtifactsDir,
		readyAt, sess.Outcome, sess.Summary, sess.EvidenceTTLSeconds, sess.EvidenceTTLMS, sess.MaxEvidenceTTLSeconds,
		evidenceExpiresAt, evidenceExpired, sess.ImageID,
	)
	return err
}

func migrateSchema(db *sql.DB) error {
	rows, err := db.Query("PRAGMA table_info(sessions);")
	if err != nil {
		return err
	}
	existing := make(map[string]bool)
	for rows.Next() {
		var (
			cid       int
			name      string
			colType   string
			notNull   int
			dfltValue sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		existing[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	additions := []struct {
		name string
		ddl  string
	}{
		{"kottos_version", "TEXT NOT NULL DEFAULT ''"},
		{"profile_sha256", "TEXT NOT NULL DEFAULT ''"},
		{"overlay_sha256", "TEXT NOT NULL DEFAULT ''"},
		{"artifacts_dir", "TEXT NOT NULL DEFAULT ''"},
		{"ready_at", "TEXT NOT NULL DEFAULT ''"},
		{"outcome", "TEXT NOT NULL DEFAULT ''"},
		{"summary", "TEXT NOT NULL DEFAULT ''"},
		{"evidence_ttl_seconds", "INTEGER NOT NULL DEFAULT 0"},
		{"evidence_ttl_ms", "INTEGER NOT NULL DEFAULT 0"},
		{"max_evidence_ttl_seconds", "INTEGER NOT NULL DEFAULT 0"},
		{"evidence_expires_at", "TEXT NOT NULL DEFAULT ''"},
		{"evidence_expired", "INTEGER NOT NULL DEFAULT 0"},
		{"image_id", "TEXT NOT NULL DEFAULT ''"},
	}
	for _, col := range additions {
		if existing[col.name] {
			continue
		}
		if _, err := db.Exec("ALTER TABLE sessions ADD COLUMN " + col.name + " " + col.ddl); err != nil {
			return fmt.Errorf("migrate column %s: %w", col.name, err)
		}
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanSession(row rowScanner) (Session, error) {
	var (
		sess               Session
		slotVal            sql.NullInt64
		stateStr           string
		startTicks         int64
		expiresStr         string
		memMB              int
		cpus               float64
		procs              int
		createdStr         string
		updatedStr         string
		closedStr          string
		readyStr           string
		evidenceExpiresStr string
		evidenceExpiredInt int
	)
	err := row.Scan(
		&sess.ID, &slotVal, &stateStr, &sess.Owner, &sess.ProfileName, &sess.ProfileVersion, &sess.ProfileChannel, &sess.ProfilePath,
		&sess.WorkDir, &sess.VolumeDir, &sess.Network, &sess.Overlay, &sess.RequestID, &sess.CloseRequestID,
		&sess.PID, &sess.PGID, &sess.BootID, &startTicks, &sess.Port, &sess.Endpoint, &sess.LogPath,
		&sess.TTLSeconds, &expiresStr, &memMB, &cpus, &procs,
		&createdStr, &updatedStr, &closedStr,
		&sess.KottosVersion, &sess.ProfileSHA256, &sess.OverlaySHA256, &sess.ArtifactsDir,
		&readyStr, &sess.Outcome, &sess.Summary, &sess.EvidenceTTLSeconds, &sess.EvidenceTTLMS, &sess.MaxEvidenceTTLSeconds,
		&evidenceExpiresStr, &evidenceExpiredInt, &sess.ImageID,
	)
	if err != nil {
		return Session{}, err
	}
	if slotVal.Valid {
		sess.Slot = int(slotVal.Int64)
	}
	sess.State = State(stateStr)
	sess.EvidenceExpired = evidenceExpiredInt != 0
	if startTicks > 0 {
		sess.ProcessStartTicks = uint64(startTicks)
	}
	if memMB > 0 || cpus > 0 || procs > 0 {
		sess.Limits = &profile.Resources{
			MemoryMB:  memMB,
			CPUs:      cpus,
			Processes: procs,
		}
	}
	if createdStr != "" {
		if t, err := time.Parse(time.RFC3339Nano, createdStr); err == nil {
			sess.CreatedAt = t
		}
	}
	if updatedStr != "" {
		if t, err := time.Parse(time.RFC3339Nano, updatedStr); err == nil {
			sess.UpdatedAt = t
		}
	}
	if expiresStr != "" {
		if t, err := time.Parse(time.RFC3339Nano, expiresStr); err == nil {
			sess.ExpiresAt = &t
		}
	}
	if closedStr != "" {
		if t, err := time.Parse(time.RFC3339Nano, closedStr); err == nil {
			sess.ClosedAt = &t
		}
	}
	if readyStr != "" {
		if t, err := time.Parse(time.RFC3339Nano, readyStr); err == nil {
			sess.ReadyAt = &t
		}
	}
	if evidenceExpiresStr != "" {
		if t, err := time.Parse(time.RFC3339Nano, evidenceExpiresStr); err == nil {
			sess.EvidenceExpiresAt = &t
		}
	}
	return sess, nil
}
