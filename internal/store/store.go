// Package store implements SQLite persistence for sessions, transcripts, events, findings and notes.
package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    scope_json TEXT NOT NULL DEFAULT '{}',
    workspace TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    role TEXT NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    tool_calls_json TEXT,
    tool_call_id TEXT,
    name TEXT,
    agent TEXT NOT NULL DEFAULT 'orchestrator',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id, id);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    text TEXT NOT NULL DEFAULT '',
    data_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id, id);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'general',
    target TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    cvss TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_session ON findings(session_id, id);
CREATE TABLE IF NOT EXISTS notes (
    session_id TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (session_id, key)
);
`

func nowISO() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05+00:00")
}

// Store is a SQLite-backed session store.
type Store struct {
	path string
	mu   sync.Mutex
	db   *sql.DB
}

// Open opens (creating if needed) the SQLite database at path.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=30000;"); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{path: path, db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Path returns the database path.
func (s *Store) Path() string { return s.path }

func normalizeValue(v any) any {
	switch x := v.(type) {
	case []byte:
		return string(x)
	case int64:
		return int(x)
	default:
		return v
	}
}

func queryMaps(db *sql.DB, query string, args ...any) ([]map[string]any, error) {
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		item := make(map[string]any, len(cols))
		for i, c := range cols {
			item[c] = normalizeValue(vals[i])
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func queryOne(db *sql.DB, query string, args ...any) (map[string]any, error) {
	rows, err := queryMaps(db, query, args...)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return rows[0], nil
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%012x", time.Now().UnixNano())[:n*2]
	}
	return hex.EncodeToString(buf)
}

func sessionRow(row map[string]any) map[string]any {
	if row == nil {
		return nil
	}
	var scope map[string]any
	raw, _ := row["scope_json"].(string)
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &scope)
	}
	if scope == nil {
		scope = map[string]any{}
	}
	delete(row, "scope_json")
	row["scope"] = scope
	authorized, _ := scope["authorized"].(bool)
	row["authorized"] = authorized
	return row
}

// CreateSession creates a session with a random 12-hex id.
func (s *Store) CreateSession(title, model string, scope map[string]any, workspace string) (map[string]any, error) {
	id := randomHex(6)
	now := nowISO()
	if scope == nil {
		scope = map[string]any{}
	}
	scopeJSON, _ := json.Marshal(scope)
	s.mu.Lock()
	_, err := s.db.Exec("INSERT INTO sessions (id, title, model, scope_json, workspace, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'active', ?, ?)",
		id, title, model, string(scopeJSON), fmt.Sprint(workspace), now, now)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.GetSession(id)
}

// GetSession returns a session by id or nil.
func (s *Store) GetSession(id string) (map[string]any, error) {
	s.mu.Lock()
	row, err := queryOne(s.db, "SELECT * FROM sessions WHERE id = ?", id)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return sessionRow(row), nil
}

// ListSessions lists sessions ordered by updated_at desc.
func (s *Store) ListSessions(limit int) ([]map[string]any, error) {
	if limit <= 0 {
		limit = 100
	}
	s.mu.Lock()
	rows, err := queryMaps(s.db, "SELECT * FROM sessions ORDER BY updated_at DESC LIMIT ?", limit)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, row := range rows {
		data := sessionRow(row)
		if data == nil {
			continue
		}
		counts, _ := s.FindingCounts(fmt.Sprint(data["id"]))
		data["finding_counts"] = counts
		out = append(out, data)
	}
	return out, nil
}

// UpdateSession updates selected fields (title, model, status, workspace, scope).
func (s *Store) UpdateSession(id string, fields map[string]any) error {
	sets := []string{}
	values := []any{}
	for _, key := range []string{"title", "model", "status", "workspace", "scope"} {
		value, ok := fields[key]
		if !ok {
			continue
		}
		if key == "scope" {
			raw, _ := json.Marshal(value)
			sets = append(sets, "scope_json = ?")
			values = append(values, string(raw))
		} else {
			sets = append(sets, key+" = ?")
			values = append(values, fmt.Sprint(value))
		}
	}
	if len(sets) == 0 {
		return nil
	}
	sets = append(sets, "updated_at = ?")
	values = append(values, nowISO(), id)
	s.mu.Lock()
	_, err := s.db.Exec("UPDATE sessions SET "+strings.Join(sets, ", ")+" WHERE id = ?", values...)
	s.mu.Unlock()
	return err
}

// DeleteSession removes a session and all child rows.
func (s *Store) DeleteSession(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, table := range []string{"messages", "events", "findings", "notes"} {
		if _, err := s.db.Exec("DELETE FROM "+table+" WHERE session_id = ?", id); err != nil {
			return err
		}
	}
	_, err := s.db.Exec("DELETE FROM sessions WHERE id = ?", id)
	return err
}

// AddMessage inserts a message.
func (s *Store) AddMessage(sessionID, role, content string, toolCalls []map[string]any, toolCallID, name, agent string) error {
	if agent == "" {
		agent = "orchestrator"
	}
	var calls any
	if len(toolCalls) > 0 {
		raw, _ := json.Marshal(toolCalls)
		calls = string(raw)
	}
	var tcID, nm any
	if toolCallID != "" {
		tcID = toolCallID
	}
	if name != "" {
		nm = name
	}
	now := nowISO()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec("INSERT INTO messages (session_id, role, content, tool_calls_json, tool_call_id, name, agent, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		sessionID, role, content, calls, tcID, nm, agent, now); err != nil {
		return err
	}
	_, err := s.db.Exec("UPDATE sessions SET updated_at = ? WHERE id = ?", now, sessionID)
	return err
}

// GetMessages returns messages ordered by id asc, optionally filtered by agent.
func (s *Store) GetMessages(sessionID, agent string) ([]map[string]any, error) {
	query := "SELECT * FROM messages WHERE session_id = ?"
	args := []any{sessionID}
	if agent != "" {
		query += " AND agent = ?"
		args = append(args, agent)
	}
	query += " ORDER BY id ASC"
	s.mu.Lock()
	rows, err := queryMaps(s.db, query, args...)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	for _, item := range rows {
		raw, _ := item["tool_calls_json"].(string)
		delete(item, "tool_calls_json")
		if raw != "" {
			var calls []map[string]any
			if err := json.Unmarshal([]byte(raw), &calls); err == nil {
				item["tool_calls"] = calls
			} else {
				item["tool_calls"] = nil
			}
		} else {
			item["tool_calls"] = nil
		}
	}
	return rows, nil
}

// SetTitleFromText sets the session title if empty.
func (s *Store) SetTitleFromText(sessionID, text string, maxLen int) error {
	if maxLen <= 0 {
		maxLen = 64
	}
	session, err := s.GetSession(sessionID)
	if err != nil || session == nil {
		return err
	}
	if title, _ := session["title"].(string); title != "" {
		return nil
	}
	title := strings.Join(strings.Fields(text), " ")
	runes := []rune(title)
	if len(runes) > maxLen {
		title = string(runes[:maxLen])
	}
	if title != "" {
		return s.UpdateSession(sessionID, map[string]any{"title": title})
	}
	return nil
}

// AddEvent inserts an event.
func (s *Store) AddEvent(sessionID, kind, text string, data map[string]any) error {
	if data == nil {
		data = map[string]any{}
	}
	raw, err := json.Marshal(data)
	if err != nil {
		raw = []byte("{}")
	}
	s.mu.Lock()
	_, err = s.db.Exec("INSERT INTO events (session_id, kind, text, data_json, created_at) VALUES (?, ?, ?, ?, ?)",
		sessionID, kind, text, string(raw), nowISO())
	s.mu.Unlock()
	return err
}

// GetEvents returns events ordered by id asc.
func (s *Store) GetEvents(sessionID string, limit int) ([]map[string]any, error) {
	query := "SELECT * FROM events WHERE session_id = ? ORDER BY id ASC"
	args := []any{sessionID}
	if limit > 0 {
		query += " LIMIT ?"
		args = append(args, limit)
	}
	s.mu.Lock()
	rows, err := queryMaps(s.db, query, args...)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	for _, item := range rows {
		raw, _ := item["data_json"].(string)
		delete(item, "data_json")
		var data map[string]any
		if raw != "" {
			_ = json.Unmarshal([]byte(raw), &data)
		}
		if data == nil {
			data = map[string]any{}
		}
		item["data"] = data
	}
	return rows, nil
}

// FindingFields describes a finding to record.
type FindingFields struct {
	Severity    string
	Title       string
	Category    string
	Target      string
	Description string
	Evidence    string
	Remediation string
	CVSS        string
}

// AddFinding inserts or updates a finding (matched by session, lower(title), target).
func (s *Store) AddFinding(sessionID string, f FindingFields) (map[string]any, error) {
	if f.Category == "" {
		f.Category = "general"
	}
	now := nowISO()
	title := strings.TrimSpace(f.Title)
	s.mu.Lock()
	defer s.mu.Unlock()
	var findingID int64
	existing, err := queryOne(s.db, "SELECT id FROM findings WHERE session_id = ? AND lower(title) = lower(?) AND target = ?", sessionID, title, f.Target)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		findingID = int64(toInt(existing["id"]))
		_, err = s.db.Exec("UPDATE findings SET severity=?, category=?, description=?, evidence=?, remediation=?, cvss=?, updated_at=? WHERE id=?",
			f.Severity, f.Category, f.Description, f.Evidence, f.Remediation, f.CVSS, now, findingID)
	} else {
		res, e := s.db.Exec("INSERT INTO findings (session_id, severity, title, category, target, description, evidence, remediation, cvss, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
			sessionID, f.Severity, title, f.Category, f.Target, f.Description, f.Evidence, f.Remediation, f.CVSS, now, now)
		err = e
		if err == nil {
			findingID, _ = res.LastInsertId()
		}
	}
	if err != nil {
		return nil, err
	}
	if _, err := s.db.Exec("UPDATE sessions SET updated_at = ? WHERE id = ?", now, sessionID); err != nil {
		return nil, err
	}
	row, err := queryOne(s.db, "SELECT * FROM findings WHERE id = ?", findingID)
	if err != nil || row == nil {
		return map[string]any{}, err
	}
	return row, nil
}

func toInt(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	}
	return 0
}

// ToInt converts a DB numeric value to int.
func ToInt(v any) int { return toInt(v) }

// ListFindings lists findings ordered by severity then id.
func (s *Store) ListFindings(sessionID string) ([]map[string]any, error) {
	s.mu.Lock()
	rows, err := queryMaps(s.db, "SELECT * FROM findings WHERE session_id = ? ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id", sessionID)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return rows, nil
}

// GetFinding returns a finding by id or nil.
func (s *Store) GetFinding(id int) (map[string]any, error) {
	s.mu.Lock()
	row, err := queryOne(s.db, "SELECT * FROM findings WHERE id = ?", id)
	s.mu.Unlock()
	return row, err
}

// FindingCounts returns counts by severity.
func (s *Store) FindingCounts(sessionID string) (map[string]int, error) {
	s.mu.Lock()
	rows, err := queryMaps(s.db, "SELECT severity, COUNT(*) AS n FROM findings WHERE session_id = ? GROUP BY severity", sessionID)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, row := range rows {
		sev, _ := row["severity"].(string)
		counts[sev] = toInt(row["n"])
	}
	return counts, nil
}

// SetNote upserts a note.
func (s *Store) SetNote(sessionID, key, value string) error {
	s.mu.Lock()
	_, err := s.db.Exec("INSERT INTO notes (session_id, key, value, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(session_id, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
		sessionID, key, value, nowISO())
	s.mu.Unlock()
	return err
}

// GetNote returns a note value and whether it exists.
func (s *Store) GetNote(sessionID, key string) (string, bool, error) {
	s.mu.Lock()
	row, err := queryOne(s.db, "SELECT value FROM notes WHERE session_id = ? AND key = ?", sessionID, key)
	s.mu.Unlock()
	if err != nil || row == nil {
		return "", false, err
	}
	val, _ := row["value"].(string)
	return val, true, nil
}

// KV is an ordered note entry.
type KV struct {
	Key   string
	Value string
}

// ListNotes returns notes ordered by key.
func (s *Store) ListNotes(sessionID string) ([]KV, error) {
	s.mu.Lock()
	rows, err := queryMaps(s.db, "SELECT key, value FROM notes WHERE session_id = ? ORDER BY key", sessionID)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	out := make([]KV, 0, len(rows))
	for _, row := range rows {
		k, _ := row["key"].(string)
		v, _ := row["value"].(string)
		out = append(out, KV{Key: k, Value: v})
	}
	return out, nil
}

// NotesMap converts ordered notes into a map.
func NotesMap(notes []KV) map[string]string {
	out := make(map[string]string, len(notes))
	for _, n := range notes {
		out[n.Key] = n.Value
	}
	return out
}

// ScopeOf extracts a session's scope map.
func ScopeOf(session map[string]any) map[string]any {
	scope, _ := session["scope"].(map[string]any)
	if scope == nil {
		scope = map[string]any{}
	}
	return scope
}
