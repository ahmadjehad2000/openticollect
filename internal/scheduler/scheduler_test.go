package scheduler

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"openticollect/internal/collectors"
	"openticollect/internal/config"
	"openticollect/internal/models"
	"openticollect/internal/notifier"
	"openticollect/internal/store"
)

// stubCollector returns err from Run, after waiting for ctx if block is set.
type stubCollector struct {
	block bool
	err   error
}

func (stubCollector) Name() string                       { return "stub" }
func (stubCollector) Enabled(*config.Config) bool        { return true }
func (stubCollector) MissingEnv(*config.Config) []string { return nil }
func (stubCollector) Interval() time.Duration            { return time.Hour }
func (c stubCollector) Run(ctx context.Context, _ collectors.Input) (collectors.Result, error) {
	if c.block {
		<-ctx.Done()
		return collectors.Result{}, ctx.Err()
	}
	return collectors.Result{}, c.err
}

func newTestScheduler(t *testing.T, c collectors.Collector) (*Scheduler, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return New(&config.Config{}, st, notifier.New(nil), []collectors.Collector{c}, nil, nil, nil, nil), st
}

// A run cut short by shutdown or a settings restart must not be recorded as a
// source failure: that would lower health and could auto-quiet the source.
func TestRunInterruptedByShutdownIsNotRecorded(t *testing.T) {
	s, st := newTestScheduler(t, stubCollector{block: true})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)

	if err := s.runCollector(ctx, stubCollector{block: true}); err != nil {
		t.Fatalf("runCollector() = %v, want nil for an interrupted run", err)
	}
	if run, err := st.LatestRun("stub"); err != nil || run != nil {
		t.Fatalf("LatestRun() = %+v, %v; want no recorded run", run, err)
	}
}

// A genuine failure while the scheduler is running is still recorded.
func TestRealFailureIsRecorded(t *testing.T) {
	boom := errors.New("status 503")
	s, st := newTestScheduler(t, stubCollector{err: boom})

	if err := s.runCollector(context.Background(), stubCollector{err: boom}); !errors.Is(err, boom) {
		t.Fatalf("runCollector() = %v, want %v", err, boom)
	}
	run, err := st.LatestRun("stub")
	if err != nil || run == nil || run.OK {
		t.Fatalf("LatestRun() = %+v, %v; want a recorded failed run", run, err)
	}
}

// gateCollector blocks in Run until release is closed, signalling entered.
type gateCollector struct {
	stubCollector
	entered, release chan struct{}
}

func (g gateCollector) Run(ctx context.Context, _ collectors.Input) (collectors.Result, error) {
	close(g.entered)
	<-g.release
	return collectors.Result{}, nil
}

func TestRunningIsReportedDuringARunOnly(t *testing.T) {
	g := gateCollector{entered: make(chan struct{}), release: make(chan struct{})}
	s, _ := newTestScheduler(t, g)

	done := make(chan error, 1)
	go func() { done <- s.runCollector(context.Background(), g) }()
	<-g.entered

	if since, ok := s.Running("stub"); !ok || since.IsZero() {
		t.Fatalf("Running(stub) = %v, %v during a run; want a start time", since, ok)
	}
	if got := s.RunningNames(); len(got) != 1 || got[0] != "stub" {
		t.Fatalf("RunningNames() = %v during a run", got)
	}
	close(g.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Running("stub"); ok || len(s.RunningNames()) != 0 {
		t.Fatal("collector still reported running after its run finished")
	}
}

// warnCollector finds one paste but reports that one of its sites failed.
type warnCollector struct{ stubCollector }

func (warnCollector) Run(context.Context, collectors.Input) (collectors.Result, error) {
	return collectors.Result{
		ItemsFetched: 1,
		Findings: []models.Finding{{Source: "stub", SourceURL: "https://p.test/1", MatchedKeyword: "acme",
			Severity: "warn", Excerpt: "acme", Hash: "warn-1", Status: "new"}},
		Warning: "pastebin: no paste links",
	}, nil
}

// A partly working run keeps its findings and is recorded OK with its
// warning, so it shows as degraded without counting towards auto-pause.
func TestPartialRunKeepsFindingsAndWarning(t *testing.T) {
	c := warnCollector{}
	s, st := newTestScheduler(t, c)
	for i := 0; i < quietAfterFailures+1; i++ {
		if err := s.runCollector(context.Background(), c); err != nil {
			t.Fatal(err)
		}
	}
	run, err := st.LatestRun("stub")
	if err != nil || run == nil || !run.OK || run.Error != "pastebin: no paste links" {
		t.Fatalf("LatestRun() = %+v, %v; want OK with the warning", run, err)
	}
	if n, _ := st.CountFindings(); n != 1 {
		t.Fatalf("findings stored = %d, want 1", n)
	}
	if on, _ := st.SourceEnabled("stub"); !on {
		t.Fatal("warnings must never auto-pause a source")
	}
}

// A finding a suppression rule catches on arrival is stored but not alerted.
func TestRuleSuppressedFindingIsNotAlerted(t *testing.T) {
	c := warnCollector{}
	s, st := newTestScheduler(t, c)
	if _, err := st.CreateSuppressRule(models.SuppressRule{Scope: "host", Value: "p.test"}); err != nil {
		t.Fatal(err)
	}
	if err := s.runCollector(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	fs, _, _ := st.ListFindings(store.FindingFilter{Limit: 10})
	if len(fs) != 1 || fs[0].Status != "suppressed" || fs[0].NotifiedAt != nil {
		t.Fatalf("findings = %+v; want one suppressed, never notified", fs)
	}
}
