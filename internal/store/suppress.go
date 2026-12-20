package store

import (
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
	"openticollect/internal/models"
)

// CreateSuppressRule validates and stores a rule. A host or domain value may
// be given as a URL; it is reduced to the host or registrable domain.
func (s *Store) CreateSuppressRule(r models.SuppressRule) (int64, error) {
	r.Value = strings.TrimSpace(r.Value)
	switch r.Scope {
	case "host":
		r.Value = hostOf(r.Value)
	case "domain":
		r.Value = domainOf(hostOf(r.Value))
	case "text":
		if len([]rune(r.Value)) < 3 {
			return 0, fmt.Errorf("suppression text must be at least 3 characters")
		}
	default:
		return 0, fmt.Errorf("store: invalid suppression scope %q", r.Scope)
	}
	if r.Value == "" {
		return 0, fmt.Errorf("nothing to suppress: the %s is empty", r.Scope)
	}
	res, err := s.db.Exec(`INSERT INTO suppress_rules(source, keyword, scope, value, note, expires_at, created_by)
		VALUES(?,?,?,?,?,?,?)`, r.Source, r.Keyword, r.Scope, r.Value, clip(strings.TrimSpace(r.Note), 200),
		r.ExpiresAt, r.CreatedBy)
	if err != nil {
		return 0, fmt.Errorf("store: create suppression rule: %w", err)
	}
	return res.LastInsertId()
}

func (s *Store) ListSuppressRules() ([]models.SuppressRule, error) {
	rows, err := s.db.Query(`SELECT id, source, keyword, scope, value, note, expires_at, hits, created_by, created_at
		FROM suppress_rules ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, fmt.Errorf("store: list suppression rules: %w", err)
	}
	defer rows.Close()
	var out []models.SuppressRule
	for rows.Next() {
		var r models.SuppressRule
		var exp sql.NullTime
		if err := rows.Scan(&r.ID, &r.Source, &r.Keyword, &r.Scope, &r.Value, &r.Note, &exp,
			&r.Hits, &r.CreatedBy, &r.CreatedAt); err != nil {
			return nil, fmt.Errorf("store: scan suppression rule: %w", err)
		}
		if exp.Valid {
			t := exp.Time
			r.ExpiresAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSuppressRule(id int64) error {
	if _, err := s.db.Exec(`DELETE FROM suppress_rules WHERE id = ?`, id); err != nil {
		return fmt.Errorf("store: delete suppression rule: %w", err)
	}
	return nil
}

// activeRules returns rules that have not expired.
func (s *Store) activeRules(now time.Time) ([]models.SuppressRule, error) {
	all, err := s.ListSuppressRules()
	if err != nil {
		return nil, err
	}
	var out []models.SuppressRule
	for _, r := range all {
		if r.ExpiresAt == nil || r.ExpiresAt.After(now) {
			out = append(out, r)
		}
	}
	return out, nil
}

// RuleMatches reports whether rule r covers finding f.
func RuleMatches(r models.SuppressRule, f models.Finding) bool {
	if r.Source != "" && r.Source != f.Source {
		return false
	}
	if r.Keyword != "" && !strings.EqualFold(r.Keyword, f.MatchedKeyword) {
		return false
	}
	switch r.Scope {
	case "host":
		return hostOf(f.SourceURL) == r.Value
	case "domain":
		return domainOf(hostOf(f.SourceURL)) == r.Value
	case "text":
		return strings.Contains(strings.ToLower(f.Excerpt), strings.ToLower(r.Value))
	}
	return false
}

func matchingRule(rules []models.SuppressRule, f models.Finding) *models.SuppressRule {
	for i := range rules {
		if RuleMatches(rules[i], f) {
			return &rules[i]
		}
	}
	return nil
}

// ApplySuppressRule suppresses existing new findings the rule covers and
// returns how many it changed.
func (s *Store) ApplySuppressRule(ruleID int64, actor string) (int, error) {
	rules, err := s.ListSuppressRules()
	if err != nil {
		return 0, err
	}
	var rule *models.SuppressRule
	for i := range rules {
		if rules[i].ID == ruleID {
			rule = &rules[i]
		}
	}
	if rule == nil {
		return 0, fmt.Errorf("store: suppression rule %d not found", ruleID)
	}
	fs, _, err := s.ListFindings(FindingFilter{Statuses: []string{"new"}, Limit: 100000})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, f := range fs {
		if !RuleMatches(*rule, f) {
			continue
		}
		if err := s.ChangeFindingStatus(f.ID, "suppressed", actor,
			fmt.Sprintf("by rule #%d (%s)", rule.ID, ruleLabel(*rule))); err != nil {
			return n, err
		}
		n++
	}
	if n > 0 {
		_, err = s.db.Exec(`UPDATE suppress_rules SET hits = hits + ? WHERE id = ?`, n, rule.ID)
	}
	return n, err
}

func ruleLabel(r models.SuppressRule) string {
	return r.Scope + " " + r.Value
}

// hostOf returns the lowercase host of a URL or bare host name.
func hostOf(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if !strings.Contains(v, "://") {
		v = "http://" + v
	}
	u, err := url.Parse(v)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

// domainOf returns the registrable domain of host, or host itself when it
// has none (an IP address or .onion name).
func domainOf(host string) string {
	if host == "" {
		return ""
	}
	if reg, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return reg
	}
	return host
}
