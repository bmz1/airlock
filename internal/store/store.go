package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/bmz1/airlock/internal/protocol"
)

// ErrNotFound is returned when a sandbox or snapshot does not exist.
var ErrNotFound = errors.New("not found")

// SandboxStatus represents the lifecycle state of a logical Airlock sandbox.
type SandboxStatus string

const (
	SandboxStatusCreating    SandboxStatus = "creating"
	SandboxStatusRunning     SandboxStatus = "running"
	SandboxStatusSuspended   SandboxStatus = "suspended"
	SandboxStatusArchiving   SandboxStatus = "archiving"
	SandboxStatusArchived    SandboxStatus = "archived"
	SandboxStatusTerminating SandboxStatus = "terminating"
	SandboxStatusTerminated  SandboxStatus = "terminated"
	SandboxStatusFailed      SandboxStatus = "failed"
)

// Sandbox is the persistent logical sandbox entity (survives across 8h MicroVM rollovers).
type Sandbox struct {
	ID               string               `json:"id"`
	TenantID         string               `json:"tenantId,omitempty"`
	Name             string               `json:"name,omitempty"`
	Image            string               `json:"image"`
	Status           SandboxStatus        `json:"status"`
	Persistent       bool                 `json:"persistent"`
	ProviderID       string               `json:"providerId,omitempty"`
	Endpoint         string               `json:"endpoint,omitempty"`
	DaemonSecret     string               `json:"-"`
	Ports            []int                `json:"ports,omitempty"`
	Mounts           []protocol.MountSpec `json:"mounts,omitempty"`
	Tags             map[string]string    `json:"tags,omitempty"`
	IdleTimeoutSec   int                  `json:"idleTimeoutSec"`
	MaxDurationSec   int                  `json:"maxDurationSec"`
	ArchiveS3Key     string               `json:"archiveS3Key,omitempty"`
	SessionStartedAt *time.Time           `json:"sessionStartedAt,omitempty"`
	LastActivityAt   time.Time            `json:"lastActivityAt"`
	CreatedAt        time.Time            `json:"createdAt"`
	UpdatedAt        time.Time            `json:"updatedAt"`
}

// Snapshot represents a reusable workspace checkpoint stored in S3.
type Snapshot struct {
	ID              string    `json:"id"`
	TenantID        string    `json:"tenantId,omitempty"`
	Name            string    `json:"name,omitempty"`
	SourceSandboxID string    `json:"sourceSandboxId"`
	Image           string    `json:"image"`
	S3Key           string    `json:"s3Key"`
	SizeBytes       int64     `json:"sizeBytes"`
	CreatedAt       time.Time `json:"createdAt"`
}

// SQLiteStore implements sandbox and snapshot persistence using pure-Go SQLite.
type SQLiteStore struct {
	db *sql.DB
}

// NewSQLiteStore opens a SQLite database (e.g. "./airlock.db" or ":memory:") and runs migrations.
func NewSQLiteStore(dsn string) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1) // Serialize writes cleanly on single-node SQLite.

	if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("configure sqlite pragmas: %w", err)
	}

	s := &SQLiteStore{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *SQLiteStore) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS sandboxes (
	id TEXT PRIMARY KEY,
	tenant_id TEXT NOT NULL DEFAULT '',
	name TEXT NOT NULL DEFAULT '',
	image TEXT NOT NULL,
	status TEXT NOT NULL,
	persistent INTEGER NOT NULL DEFAULT 1,
	provider_id TEXT NOT NULL DEFAULT '',
	endpoint TEXT NOT NULL DEFAULT '',
	daemon_secret TEXT NOT NULL DEFAULT '',
	ports_json TEXT NOT NULL DEFAULT '[]',
	mounts_json TEXT NOT NULL DEFAULT '[]',
	tags_json TEXT NOT NULL DEFAULT '{}',
	idle_timeout_sec INTEGER NOT NULL DEFAULT 600,
	max_duration_sec INTEGER NOT NULL DEFAULT 28800,
	archive_s3_key TEXT NOT NULL DEFAULT '',
	session_started_at DATETIME,
	last_activity_at DATETIME NOT NULL,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS snapshots (
	id TEXT PRIMARY KEY,
	tenant_id TEXT NOT NULL DEFAULT '',
	name TEXT NOT NULL DEFAULT '',
	source_sandbox_id TEXT NOT NULL,
	image TEXT NOT NULL,
	s3_key TEXT NOT NULL,
	size_bytes INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL
);
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	// Backfill tenant_id columns on pre-existing SQLite databases.
	for _, stmt := range []string{
		`ALTER TABLE sandboxes ADD COLUMN tenant_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE snapshots ADD COLUMN tenant_id TEXT NOT NULL DEFAULT ''`,
	} {
		if _, err := s.db.Exec(stmt); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return err
		}
	}
	_, err := s.db.Exec(`
		CREATE INDEX IF NOT EXISTS idx_sandboxes_tenant ON sandboxes(tenant_id);
		CREATE INDEX IF NOT EXISTS idx_snapshots_tenant ON snapshots(tenant_id);
	`)
	return err
}

func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

func (s *SQLiteStore) CreateSandbox(ctx context.Context, sb Sandbox) error {
	portsJSON, mountsJSON, tagsJSON, err := marshalSandboxJSON(sb)
	if err != nil {
		return err
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO sandboxes (
			id, tenant_id, name, image, status, persistent, provider_id, endpoint, daemon_secret,
			ports_json, mounts_json, tags_json, idle_timeout_sec, max_duration_sec,
			archive_s3_key, session_started_at, last_activity_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		sb.ID, sb.TenantID, sb.Name, sb.Image, string(sb.Status), boolToInt(sb.Persistent),
		sb.ProviderID, sb.Endpoint, sb.DaemonSecret,
		portsJSON, mountsJSON, tagsJSON,
		sb.IdleTimeoutSec, sb.MaxDurationSec, sb.ArchiveS3Key,
		sb.SessionStartedAt, sb.LastActivityAt.UTC(), sb.CreatedAt.UTC(), sb.UpdatedAt.UTC(),
	)
	return err
}

func (s *SQLiteStore) GetSandbox(ctx context.Context, id string) (Sandbox, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, tenant_id, name, image, status, persistent, provider_id, endpoint, daemon_secret,
			ports_json, mounts_json, tags_json, idle_timeout_sec, max_duration_sec,
			archive_s3_key, session_started_at, last_activity_at, created_at, updated_at
		FROM sandboxes WHERE id = ?
	`, id)
	return scanSandbox(row)
}

func (s *SQLiteStore) ListSandboxes(ctx context.Context, status SandboxStatus) ([]Sandbox, error) {
	query := `
		SELECT id, tenant_id, name, image, status, persistent, provider_id, endpoint, daemon_secret,
			ports_json, mounts_json, tags_json, idle_timeout_sec, max_duration_sec,
			archive_s3_key, session_started_at, last_activity_at, created_at, updated_at
		FROM sandboxes`
	var args []any
	if status != "" {
		query += " WHERE status = ?"
		args = append(args, string(status))
	}
	query += " ORDER BY created_at DESC"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Sandbox
	for rows.Next() {
		sb, err := scanSandbox(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sb)
	}
	return out, rows.Err()
}

// CountActiveSandboxes returns the number of sandboxes holding compute or awaiting VM cleanup
// (creating, running, suspended, archiving, or failed/terminating with a non-empty provider_id).
func (s *SQLiteStore) CountActiveSandboxes(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM sandboxes WHERE status IN (?, ?, ?, ?) OR (status IN (?, ?) AND provider_id != '')
	`, string(SandboxStatusCreating), string(SandboxStatusRunning), string(SandboxStatusSuspended), string(SandboxStatusArchiving), string(SandboxStatusFailed), string(SandboxStatusTerminating)).Scan(&count)
	return count, err
}

func (s *SQLiteStore) UpdateSandbox(ctx context.Context, sb Sandbox) error {
	portsJSON, mountsJSON, tagsJSON, err := marshalSandboxJSON(sb)
	if err != nil {
		return err
	}

	res, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes SET
			name = ?, image = ?, status = ?, persistent = ?, provider_id = ?,
			endpoint = ?, daemon_secret = ?, ports_json = ?, mounts_json = ?,
			tags_json = ?, idle_timeout_sec = ?, max_duration_sec = ?,
			archive_s3_key = ?, session_started_at = ?, last_activity_at = ?, updated_at = ?
		WHERE id = ?
	`,
		sb.Name, sb.Image, string(sb.Status), boolToInt(sb.Persistent), sb.ProviderID,
		sb.Endpoint, sb.DaemonSecret, portsJSON, mountsJSON, tagsJSON,
		sb.IdleTimeoutSec, sb.MaxDurationSec, sb.ArchiveS3Key,
		sb.SessionStartedAt, sb.LastActivityAt.UTC(), sb.UpdatedAt.UTC(),
		sb.ID,
	)
	if err != nil {
		return err
	}
	return checkRowsAffected(res)
}

// TouchActivity atomically updates last_activity_at without clobbering concurrent state transitions.
func (s *SQLiteStore) TouchActivity(ctx context.Context, id string, at time.Time) error {
	t := at.UTC()
	res, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes SET last_activity_at = ?, updated_at = ? WHERE id = ?
	`, t, t, id)
	if err != nil {
		return err
	}
	return checkRowsAffected(res)
}

func (s *SQLiteStore) DeleteSandbox(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sandboxes WHERE id = ?`, id)
	if err != nil {
		return err
	}
	return checkRowsAffected(res)
}

func (s *SQLiteStore) CreateSnapshot(ctx context.Context, snap Snapshot) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO snapshots (id, tenant_id, name, source_sandbox_id, image, s3_key, size_bytes, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, snap.ID, snap.TenantID, snap.Name, snap.SourceSandboxID, snap.Image, snap.S3Key, snap.SizeBytes, snap.CreatedAt.UTC())
	return err
}

func (s *SQLiteStore) GetSnapshot(ctx context.Context, id string) (Snapshot, error) {
	var snap Snapshot
	err := s.db.QueryRowContext(ctx, `
		SELECT id, tenant_id, name, source_sandbox_id, image, s3_key, size_bytes, created_at
		FROM snapshots WHERE id = ?
	`, id).Scan(&snap.ID, &snap.TenantID, &snap.Name, &snap.SourceSandboxID, &snap.Image, &snap.S3Key, &snap.SizeBytes, &snap.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Snapshot{}, ErrNotFound
	}
	return snap, err
}

func (s *SQLiteStore) ListSnapshots(ctx context.Context) ([]Snapshot, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, tenant_id, name, source_sandbox_id, image, s3_key, size_bytes, created_at
		FROM snapshots ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Snapshot
	for rows.Next() {
		var snap Snapshot
		if err := rows.Scan(&snap.ID, &snap.TenantID, &snap.Name, &snap.SourceSandboxID, &snap.Image, &snap.S3Key, &snap.SizeBytes, &snap.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, snap)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteSnapshot(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM snapshots WHERE id = ?`, id)
	if err != nil {
		return err
	}
	return checkRowsAffected(res)
}

func marshalSandboxJSON(sb Sandbox) (portsJSON, mountsJSON, tagsJSON string, err error) {
	pb, err := json.Marshal(sb.Ports)
	if err != nil {
		return "", "", "", fmt.Errorf("marshal ports: %w", err)
	}
	mb, err := json.Marshal(sb.Mounts)
	if err != nil {
		return "", "", "", fmt.Errorf("marshal mounts: %w", err)
	}
	tb, err := json.Marshal(sb.Tags)
	if err != nil {
		return "", "", "", fmt.Errorf("marshal tags: %w", err)
	}
	return string(pb), string(mb), string(tb), nil
}

func checkRowsAffected(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanSandbox(row scanner) (Sandbox, error) {
	var (
		sb          Sandbox
		statusStr   string
		persistent  int
		portsJSON   string
		mountsJSON  string
		tagsJSON    string
		sessionTime sql.NullTime
	)
	err := row.Scan(
		&sb.ID, &sb.TenantID, &sb.Name, &sb.Image, &statusStr, &persistent,
		&sb.ProviderID, &sb.Endpoint, &sb.DaemonSecret,
		&portsJSON, &mountsJSON, &tagsJSON,
		&sb.IdleTimeoutSec, &sb.MaxDurationSec, &sb.ArchiveS3Key,
		&sessionTime, &sb.LastActivityAt, &sb.CreatedAt, &sb.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Sandbox{}, ErrNotFound
	}
	if err != nil {
		return Sandbox{}, err
	}

	sb.Status = SandboxStatus(statusStr)
	sb.Persistent = persistent != 0
	if sessionTime.Valid {
		sb.SessionStartedAt = new(sessionTime.Time.UTC())
	}
	if err := json.Unmarshal([]byte(portsJSON), &sb.Ports); err != nil {
		return Sandbox{}, fmt.Errorf("unmarshal ports for %s: %w", sb.ID, err)
	}
	if err := json.Unmarshal([]byte(mountsJSON), &sb.Mounts); err != nil {
		return Sandbox{}, fmt.Errorf("unmarshal mounts for %s: %w", sb.ID, err)
	}
	if err := json.Unmarshal([]byte(tagsJSON), &sb.Tags); err != nil {
		return Sandbox{}, fmt.Errorf("unmarshal tags for %s: %w", sb.ID, err)
	}
	return sb, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
