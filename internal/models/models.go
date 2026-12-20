// Package models holds the plain data types shared across openTIcollect.
package models

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

type Keyword struct {
	ID        int64
	Value     string
	Kind      string // "literal" | "regex"
	Severity  string // "info" | "warn" | "critical"
	Enabled   bool
	CreatedAt time.Time
	// Exclude lists terms that cancel a hit when the text contains them, for
	// brands that share a name ("acme" unless "acme brick").
	Exclude []string
	// Sources limits the keyword to these collectors; empty means all.
	Sources []string
}

// Asset is a domain the user owns ("owned") or holds only to keep it from
// others ("defensive").
type Asset struct {
	ID        int64
	Domain    string // registrable domain, lowercase
	Kind      string // "owned" | "defensive"
	Note      string
	CreatedAt time.Time
}

// SuppressRule suppresses new findings that match it. Empty Source or
// Keyword match any; Scope is "host" (exact host of the source URL),
// "domain" (its registrable domain) or "text" (case-insensitive substring of
// the excerpt).
type SuppressRule struct {
	ID        int64
	Source    string
	Keyword   string
	Scope     string
	Value     string
	Note      string
	ExpiresAt *time.Time
	Hits      int
	CreatedBy string
	CreatedAt time.Time
}

// FindingEvent is one entry in a finding's history.
type FindingEvent struct {
	ID        int64
	FindingID int64
	At        time.Time
	Actor     string
	Action    string // "status", "note", "rule"
	Note      string
}

type Finding struct {
	ID             int64
	Source         string
	SourceURL      string
	MatchedKeyword string
	Severity       string
	Excerpt        string
	Raw            string // JSON text, may be empty
	Hash           string
	Status         string // "new" | "reviewed" | "suppressed"
	RiskScore      int    // 0–100, computed by the risk package
	NotifiedAt     *time.Time
	CreatedAt      time.Time
}

// Indicator is a structured IOC extracted from a finding and persisted.
type Indicator struct {
	ID        int64
	FindingID int64
	Kind      string // ioc.Kind value, e.g. "ipv4", "domain", "email"
	Value     string
	CreatedAt time.Time
}

type Run struct {
	ID              int64
	Source          string
	StartedAt       time.Time
	FinishedAt      *time.Time
	OK              bool
	ItemsFetched    int
	FindingsCreated int
	Error           string
}

// CorrelationRule is a user-defined correlation rule for the custom engine.
type CorrelationRule struct {
	ID            int64
	Name          string
	Keyword       string // empty = evaluate every keyword independently
	MinSources    int    // distinct collector sources required
	MinCount      int    // total findings required
	WindowMinutes int    // look-back window
	Severity      string // severity assigned to a correlated alert
	Enabled       bool
	CreatedAt     time.Time
}

// SourceStatus is a view model assembled by the server from scheduler + store data.
type SourceStatus struct {
	Name        string
	Status      string // "enabled" | "disabled" | "misconfigured"
	LastRun     *time.Time
	NextRun     *time.Time
	LastError   string
	MissingEnv  []string
	SuccessRate int // 0–100 over recent runs
	Runs        int // number of recent runs the rate is based on
	// RunningSince is set while a scheduled run is in progress.
	RunningSince *time.Time
	// PausedReason is set when the scheduler turned the source off itself.
	PausedReason string
	// Degraded explains why a source that is running looks blind, or is "".
	Degraded string
	Warning  string // the last run's partial-failure warning, if it ran OK
}

// SeverityRank orders severities for notifier gating. Unknown => 0.
func SeverityRank(s string) int {
	switch s {
	case "warn":
		return 1
	case "critical":
		return 2
	default:
		return 0
	}
}

func ValidSeverity(s string) bool {
	return s == "info" || s == "warn" || s == "critical"
}

// HashFinding is the dedupe key: sha256(source + source_url + matched_keyword).
func HashFinding(source, sourceURL, keyword string) string {
	sum := sha256.Sum256([]byte(source + "\x00" + sourceURL + "\x00" + keyword))
	return hex.EncodeToString(sum[:])
}
