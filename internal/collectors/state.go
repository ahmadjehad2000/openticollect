package collectors

import (
	"encoding/json"
	"strconv"
	"sync"
	"time"
)

// State is a collector's persistent key/value memory between runs: crawl
// cursors, discovered sources, "last done" timestamps. The scheduler hands
// each collector a store-backed State scoped to that collector; on-demand
// test runs get a throwaway MemState so they never move a cursor.
type State interface {
	Get(key string) (string, bool)
	Set(key, value string) error
	Delete(key string) error
}

// MemState is an in-memory State, used for test runs and unit tests.
type MemState struct {
	mu sync.Mutex
	m  map[string]string
}

func NewMemState() *MemState { return &MemState{m: map[string]string{}} }

func (s *MemState) Get(key string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[key]
	return v, ok
}

func (s *MemState) Set(key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = value
	return nil
}

func (s *MemState) Delete(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key)
	return nil
}

// stateOf returns in.State, or a fresh MemState when none was provided, so a
// collector never has to nil-check.
func stateOf(in Input) State {
	if in.State != nil {
		return in.State
	}
	return NewMemState()
}

// sharedOf returns in.Shared, or a fresh MemState when none was provided.
func sharedOf(in Input) State {
	if in.Shared != nil {
		return in.Shared
	}
	return NewMemState()
}

func stateInt(st State, key string) int64 {
	v, ok := st.Get(key)
	if !ok {
		return 0
	}
	n, _ := strconv.ParseInt(v, 10, 64)
	return n
}

func setStateInt(st State, key string, n int64) {
	_ = st.Set(key, strconv.FormatInt(n, 10))
}

// stateDue reports whether at least every has passed since the timestamp
// stored under key (absent = due).
func stateDue(st State, key string, every time.Duration, now time.Time) bool {
	last := stateInt(st, key)
	return last == 0 || now.Sub(time.Unix(last, 0)) >= every
}

func stateStrings(st State, key string) []string {
	v, ok := st.Get(key)
	if !ok {
		return nil
	}
	var out []string
	_ = json.Unmarshal([]byte(v), &out)
	return out
}

func setStateStrings(st State, key string, vals []string) {
	b, _ := json.Marshal(vals)
	_ = st.Set(key, string(b))
}

// stateString returns the value under key, or "" when absent.
func stateString(st State, key string) string {
	v, _ := st.Get(key)
	return v
}
