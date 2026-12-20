package store

import (
	"fmt"
	"strings"

	"golang.org/x/net/publicsuffix"
	"openticollect/internal/models"
)

// NormalizeAssetDomain reduces input such as "https://www.Acme.co.uk/login"
// to its registrable domain ("acme.co.uk"), or explains why it is not one.
func NormalizeAssetDomain(in string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(in))
	if i := strings.Index(d, "://"); i >= 0 {
		d = d[i+3:]
	}
	if i := strings.IndexAny(d, "/?#"); i >= 0 {
		d = d[:i]
	}
	if i := strings.LastIndex(d, "@"); i >= 0 {
		d = d[i+1:]
	}
	if i := strings.LastIndex(d, ":"); i >= 0 && !strings.Contains(d[i:], ".") {
		d = d[:i]
	}
	d = strings.TrimSuffix(strings.TrimPrefix(d, "*."), ".")
	if d == "" {
		return "", fmt.Errorf("enter a domain such as acme.com")
	}
	for _, r := range d {
		if !(r == '.' || r == '-' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return "", fmt.Errorf("%q is not a domain name (use the xn-- form for internationalised names)", in)
		}
	}
	reg, err := publicsuffix.EffectiveTLDPlusOne(d)
	if err != nil {
		return "", fmt.Errorf("%q is not a registrable domain", in)
	}
	if _, icann := publicsuffix.PublicSuffix(reg); !icann {
		return "", fmt.Errorf("%q is not under a public domain suffix", in)
	}
	return reg, nil
}

// CreateAsset adds a domain the user owns or holds defensively. Subdomains
// and URLs are reduced to the registrable domain.
func (s *Store) CreateAsset(domain, kind, note string) (int64, error) {
	reg, err := NormalizeAssetDomain(domain)
	if err != nil {
		return 0, err
	}
	if kind != "owned" && kind != "defensive" {
		return 0, fmt.Errorf("store: invalid asset kind %q", kind)
	}
	note = strings.TrimSpace(note)
	if len(note) > 200 {
		note = note[:200]
	}
	res, err := s.db.Exec(`INSERT INTO assets(domain, kind, note) VALUES(?,?,?)`, reg, kind, note)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return 0, fmt.Errorf("%s is already in your domains", reg)
		}
		return 0, fmt.Errorf("store: create asset: %w", err)
	}
	return res.LastInsertId()
}

func (s *Store) ListAssets() ([]models.Asset, error) {
	rows, err := s.db.Query(`SELECT id, domain, kind, note, created_at FROM assets ORDER BY kind = 'defensive', domain`)
	if err != nil {
		return nil, fmt.Errorf("store: list assets: %w", err)
	}
	defer rows.Close()
	var out []models.Asset
	for rows.Next() {
		var a models.Asset
		if err := rows.Scan(&a.ID, &a.Domain, &a.Kind, &a.Note, &a.CreatedAt); err != nil {
			return nil, fmt.Errorf("store: scan asset: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) DeleteAsset(id int64) error {
	if _, err := s.db.Exec(`DELETE FROM assets WHERE id = ?`, id); err != nil {
		return fmt.Errorf("store: delete asset: %w", err)
	}
	return nil
}
