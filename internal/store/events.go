package store

import (
	"fmt"
	"strings"

	"openticollect/internal/models"
)

// ChangeFindingStatus sets a finding's status and records who did it. A
// change to the status it already has records nothing.
func (s *Store) ChangeFindingStatus(id int64, status, actor, note string) error {
	if status != "new" && status != "reviewed" && status != "suppressed" {
		return fmt.Errorf("store: invalid finding status %q", status)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	defer tx.Rollback()
	var old string
	if err := tx.QueryRow(`SELECT status FROM findings WHERE id = ?`, id).Scan(&old); err != nil {
		return fmt.Errorf("store: finding %d: %w", id, err)
	}
	if old == status {
		return nil
	}
	if _, err := tx.Exec(`UPDATE findings SET status = ? WHERE id = ?`, status, id); err != nil {
		return fmt.Errorf("store: set finding status: %w", err)
	}
	text := old + " → " + status
	if note != "" {
		text += " " + note
	}
	if _, err := tx.Exec(`INSERT INTO finding_events(finding_id, actor, action, note) VALUES(?,?,?,?)`,
		id, actorOr(actor), "status", text); err != nil {
		return fmt.Errorf("store: record status event: %w", err)
	}
	return tx.Commit()
}

// AddFindingNote attaches a free-text note to a finding.
func (s *Store) AddFindingNote(id int64, actor, note string) error {
	note = strings.TrimSpace(note)
	if note == "" {
		return fmt.Errorf("the note is empty")
	}
	if _, err := s.db.Exec(`INSERT INTO finding_events(finding_id, actor, action, note)
		SELECT id, ?, 'note', ? FROM findings WHERE id = ?`, actorOr(actor), clip(note, 4000), id); err != nil {
		return fmt.Errorf("store: add note: %w", err)
	}
	return nil
}

// FindingEvents returns a finding's history, oldest first.
func (s *Store) FindingEvents(id int64) ([]models.FindingEvent, error) {
	rows, err := s.db.Query(`SELECT id, finding_id, at, actor, action, note
		FROM finding_events WHERE finding_id = ? ORDER BY at, id`, id)
	if err != nil {
		return nil, fmt.Errorf("store: finding events: %w", err)
	}
	defer rows.Close()
	var out []models.FindingEvent
	for rows.Next() {
		var e models.FindingEvent
		if err := rows.Scan(&e.ID, &e.FindingID, &e.At, &e.Actor, &e.Action, &e.Note); err != nil {
			return nil, fmt.Errorf("store: scan event: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func actorOr(a string) string {
	if a == "" {
		return "local"
	}
	return a
}
