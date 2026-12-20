package store

import (
	"fmt"
	"strings"

	"openticollect/internal/matcher"
	"openticollect/internal/models"
)

func (s *Store) CreateKeyword(value, kind, severity string) (int64, error) {
	return s.CreateKeywordFull(models.Keyword{Value: value, Kind: kind, Severity: severity, Enabled: true})
}

// CreateKeywordFull adds a keyword with its exclusions and collector scope.
func (s *Store) CreateKeywordFull(k models.Keyword) (int64, error) {
	k, err := checkKeyword(k)
	if err != nil {
		return 0, err
	}
	res, err := s.db.Exec(
		`INSERT INTO keywords(value, kind, severity, enabled, exclude, sources) VALUES(?,?,?,?,?,?)`,
		k.Value, k.Kind, k.Severity, k.Enabled, joinList(k.Exclude), joinList(k.Sources))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return 0, fmt.Errorf("%q is already on the watchlist", k.Value)
		}
		return 0, fmt.Errorf("store: create keyword: %w", err)
	}
	return res.LastInsertId()
}

// UpsertKeyword adds k, or updates the severity, state, exclusions and scope
// of the keyword with the same value and kind. It reports whether it added.
func (s *Store) UpsertKeyword(k models.Keyword) (bool, error) {
	k, err := checkKeyword(k)
	if err != nil {
		return false, err
	}
	res, err := s.db.Exec(`UPDATE keywords SET severity = ?, enabled = ?, exclude = ?, sources = ?
		WHERE value = ? AND kind = ?`, k.Severity, k.Enabled, joinList(k.Exclude), joinList(k.Sources), k.Value, k.Kind)
	if err != nil {
		return false, fmt.Errorf("store: update keyword: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return false, nil
	}
	_, err = s.CreateKeywordFull(k)
	return err == nil, err
}

func checkKeyword(k models.Keyword) (models.Keyword, error) {
	k.Value = strings.TrimSpace(k.Value)
	if k.Value == "" {
		return k, fmt.Errorf("store: keyword value is empty")
	}
	if k.Kind != "literal" && k.Kind != "regex" {
		return k, fmt.Errorf("store: invalid keyword kind %q", k.Kind)
	}
	if !models.ValidSeverity(k.Severity) {
		return k, fmt.Errorf("store: invalid severity %q", k.Severity)
	}
	if err := matcher.Validate(k.Value, k.Kind); err != nil {
		return k, err
	}
	k.Exclude = cleanList(k.Exclude)
	k.Sources = cleanList(k.Sources)
	return k, nil
}

// cleanList trims items and drops empty ones and case-insensitive repeats.
func cleanList(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[strings.ToLower(v)] {
			continue
		}
		seen[strings.ToLower(v)] = true
		out = append(out, v)
	}
	return out
}

func joinList(v []string) string { return strings.Join(v, ",") }

// SplitList splits a comma-separated list, trimming items and dropping
// empty ones.
func SplitList(v string) []string {
	return cleanList(strings.Split(v, ","))
}

func (s *Store) ListKeywords() ([]models.Keyword, error) {
	return s.queryKeywords(`SELECT id, value, kind, severity, enabled, created_at, exclude, sources
		FROM keywords ORDER BY created_at DESC`)
}

func (s *Store) EnabledKeywords() ([]models.Keyword, error) {
	return s.queryKeywords(`SELECT id, value, kind, severity, enabled, created_at, exclude, sources
		FROM keywords WHERE enabled = 1 ORDER BY created_at DESC`)
}

func (s *Store) queryKeywords(query string, args ...any) ([]models.Keyword, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: query keywords: %w", err)
	}
	defer rows.Close()
	var out []models.Keyword
	for rows.Next() {
		var k models.Keyword
		var exclude, sources string
		if err := rows.Scan(&k.ID, &k.Value, &k.Kind, &k.Severity, &k.Enabled, &k.CreatedAt,
			&exclude, &sources); err != nil {
			return nil, fmt.Errorf("store: scan keyword: %w", err)
		}
		k.Exclude, k.Sources = SplitList(exclude), SplitList(sources)
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) SetKeywordEnabled(id int64, enabled bool) error {
	_, err := s.db.Exec(`UPDATE keywords SET enabled = ? WHERE id = ?`, enabled, id)
	if err != nil {
		return fmt.Errorf("store: set keyword enabled: %w", err)
	}
	return nil
}

func (s *Store) DeleteKeyword(id int64) error {
	if _, err := s.db.Exec(`DELETE FROM keywords WHERE id = ?`, id); err != nil {
		return fmt.Errorf("store: delete keyword: %w", err)
	}
	return nil
}
