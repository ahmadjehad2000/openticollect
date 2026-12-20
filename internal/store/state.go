package store

import (
	"database/sql"
	"errors"
	"fmt"
)

// SourceState is the collector_state slice belonging to one collector. It
// satisfies collectors.State without the store importing collectors.
type SourceState struct {
	s      *Store
	source string
}

// StateFor returns the persistent key/value state for one collector.
func (s *Store) StateFor(source string) *SourceState {
	return &SourceState{s: s, source: source}
}

// Get returns the value stored under key, and whether it exists.
func (ss *SourceState) Get(key string) (string, bool) {
	var v string
	err := ss.s.db.QueryRow(
		`SELECT value FROM collector_state WHERE source = ? AND key = ?`,
		ss.source, key).Scan(&v)
	if err != nil {
		return "", false
	}
	return v, true
}

// Set upserts key = value.
func (ss *SourceState) Set(key, value string) error {
	_, err := ss.s.db.Exec(
		`INSERT INTO collector_state(source, key, value, updated_at)
		 VALUES(?, ?, ?, CURRENT_TIMESTAMP)
		 ON CONFLICT(source, key) DO UPDATE
		 SET value = excluded.value, updated_at = excluded.updated_at`,
		ss.source, key, value)
	if err != nil {
		return fmt.Errorf("store: set state %s/%s: %w", ss.source, key, err)
	}
	return nil
}

// Delete removes key; a missing key is not an error.
func (ss *SourceState) Delete(key string) error {
	_, err := ss.s.db.Exec(
		`DELETE FROM collector_state WHERE source = ? AND key = ?`, ss.source, key)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("store: delete state %s/%s: %w", ss.source, key, err)
	}
	return nil
}
