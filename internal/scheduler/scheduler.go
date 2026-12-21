// Package scheduler runs each collector on its own goroutine with jitter and
// exponential backoff, persisting every run and dispatching new findings.
package scheduler

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"math/rand"
	"net/http"
	"sort"
	"sync"
	"time"

	"openticollect/internal/collectors"
	"openticollect/internal/config"
	"openticollect/internal/correlation"
	"openticollect/internal/models"
	"openticollect/internal/notifier"
	"openticollect/internal/store"
)

const (
	runTimeout   = 2 * time.Minute
	startupDelay = 3 * time.Second
	backoffCap   = 30 * time.Minute
	// correlationLookback bounds how far back correlation reads findings;
	// each engine still applies its own (shorter) window.
	correlationLookback = 7 * 24 * time.Hour
	// correlationInterval is how often the periodic correlation pass runs.
	correlationInterval = 2 * time.Minute
	// quietAfterFailures auto-disables a source after this many consecutive
	// failed runs, so a persistently broken source stops consuming a slot.
	quietAfterFailures = 12
)

type Scheduler struct {
	cfg        *config.Config
	store      *store.Store
	notifier   *notifier.Notifier
	collectors []collectors.Collector
	correlator *correlation.Runner
	http       *http.Client
	tor        *http.Client
	log        *slog.Logger

	mu      sync.Mutex
	nextRun map[string]time.Time
	running map[string]time.Time // collectors mid-run, by start time

	proxies proxyStatus // proxies found down by proxyLoop
}

func New(cfg *config.Config, st *store.Store, n *notifier.Notifier,
	cols []collectors.Collector, corr *correlation.Runner,
	httpClient, tor *http.Client, log *slog.Logger) *Scheduler {
	if log == nil {
		log = slog.Default()
	}
	return &Scheduler{
		cfg: cfg, store: st, notifier: n, collectors: cols, correlator: corr,
		http: httpClient, tor: tor, log: log,
		nextRun: make(map[string]time.Time),
		running: make(map[string]time.Time),
	}
}

// Run starts one goroutine per collector plus a periodic correlation loop,
// and blocks until ctx is cancelled.
func (s *Scheduler) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, c := range s.collectors {
		wg.Add(1)
		go func(c collectors.Collector) {
			defer wg.Done()
			s.loop(ctx, c)
		}(c)
	}
	if s.correlator != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.correlationLoop(ctx)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.maintenanceLoop(ctx)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.proxyLoop(ctx)
	}()
	wg.Wait()
}

// runRetention is how long source run history is kept, for health and
// success-rate figures.
const runRetention = 30 * 24 * time.Hour

// maintenanceLoop prunes old data once a day: reviewed and suppressed
// findings past RETENTION_DAYS (0 keeps them), and run history past 30 days.
func (s *Scheduler) maintenanceLoop(ctx context.Context) {
	if !sleep(ctx, jitter(time.Minute)) {
		return
	}
	for {
		s.prune(time.Now())
		if !sleep(ctx, 24*time.Hour) {
			return
		}
	}
}

func (s *Scheduler) prune(now time.Time) {
	var findingsBefore time.Time
	if s.cfg.RetentionDays > 0 {
		findingsBefore = now.Add(-time.Duration(s.cfg.RetentionDays) * 24 * time.Hour)
	}
	res, err := s.store.Prune(findingsBefore, now.Add(-runRetention))
	if err != nil {
		s.log.Error("scheduler: retention failed", "err", err)
		return
	}
	s.log.Info("scheduler: retention applied", "retention_days", s.cfg.RetentionDays,
		"findings", res.Findings, "indicators", res.Indicators, "events", res.Events,
		"runs", res.Runs, "vacuumed", res.Vacuumed)
}

// correlationLoop re-evaluates correlation on a fixed interval so that rules
// added at runtime and time-windowed patterns are picked up even when no new
// findings have just landed.
func (s *Scheduler) correlationLoop(ctx context.Context) {
	if !sleep(ctx, jitter(startupDelay)) {
		return
	}
	for {
		s.correlate(ctx)
		if !sleep(ctx, correlationInterval) {
			return
		}
	}
}

// NextRun reports the next scheduled run for a collector, for the /sources page.
func (s *Scheduler) NextRun(name string) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.nextRun[name]
	return t, ok
}

// Running reports whether a collector is mid-run now, and since when, for the
// live status on the Sources page and dashboard.
func (s *Scheduler) Running(name string) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.running[name]
	return t, ok
}

// RunningNames lists the collectors running now, sorted.
func (s *Scheduler) RunningNames() []string {
	s.mu.Lock()
	names := make([]string, 0, len(s.running))
	for n := range s.running {
		names = append(names, n)
	}
	s.mu.Unlock()
	sort.Strings(names)
	return names
}

func (s *Scheduler) setRunning(name string, since time.Time, on bool) {
	s.mu.Lock()
	if on {
		s.running[name] = since
	} else {
		delete(s.running, name)
	}
	s.mu.Unlock()
}

func (s *Scheduler) setNextRun(name string, t time.Time) {
	s.mu.Lock()
	s.nextRun[name] = t
	s.mu.Unlock()
}

func (s *Scheduler) loop(ctx context.Context, c collectors.Collector) {
	if !sleep(ctx, jitter(startupDelay)) {
		return
	}
	failures := 0
	for {
		if err := s.runCollector(ctx, c); err != nil {
			failures++
		} else {
			failures = 0
		}
		wait := jitter(c.Interval())
		if failures > 0 {
			wait = backoffDuration(failures, c.Interval(), backoffCap)
		}
		s.setNextRun(c.Name(), time.Now().Add(wait))
		if !sleep(ctx, wait) {
			return
		}
	}
}

// runCollector runs one collector once: it records the run and dispatches new
// findings. It returns the collector's error (nil on success) for backoff logic.
func (s *Scheduler) runCollector(ctx context.Context, c collectors.Collector) error {
	enabled, err := s.store.SourceEnabled(c.Name())
	if err != nil {
		s.log.Error("scheduler: source state lookup failed", "collector", c.Name(), "err", err)
		return err
	}
	if !enabled {
		return nil
	}

	keywords, err := s.store.EnabledKeywords()
	if err != nil {
		s.log.Error("scheduler: load keywords failed", "collector", c.Name(), "err", err)
		return err
	}

	assets, err := s.store.ListAssets()
	if err != nil {
		s.log.Error("scheduler: load assets failed", "collector", c.Name(), "err", err)
		return err
	}

	runCtx, cancel := context.WithTimeout(ctx, collectors.RunTimeout(c, runTimeout))
	defer cancel()
	in := collectors.Input{
		Keywords: collectors.KeywordsFor(keywords, c.Name()), Assets: assets, HTTP: s.http, Tor: s.tor,
		Logger: s.log.With("collector", c.Name()),
		State:  s.store.StateFor(c.Name()),
		Shared: s.store.StateFor(collectors.SharedStateName),
	}

	started := time.Now()
	s.setRunning(c.Name(), started, true)
	res, runErr := safeRun(c, runCtx, in)
	s.setRunning(c.Name(), time.Time{}, false)
	finished := time.Now()

	// A run cut short because the scheduler is stopping (shutdown or a
	// settings restart) says nothing about the source's health: recording it
	// would count as a failure and could auto-quiet a healthy source.
	if runErr != nil && ctx.Err() != nil {
		s.log.Debug("scheduler: run interrupted by shutdown; not recorded", "collector", c.Name())
		return nil
	}

	var inserted []models.Finding
	if runErr == nil {
		inserted, err = s.store.InsertFindings(res.Findings)
		if err != nil {
			runErr = err
		}
	}

	errStr := ""
	if runErr != nil {
		errStr = runErr.Error()
	} else if res.Warning != "" {
		errStr = res.Warning
	}
	if errStr != "" {
		// Log a problem when it starts or changes; the same error every run
		// (a source that fails each minute) goes to debug, and the Sources
		// page still shows it.
		level := slog.LevelWarn
		if prev, perr := s.store.LatestRun(c.Name()); perr == nil && prev != nil && prev.Error == errStr {
			level = slog.LevelDebug
		}
		if runErr != nil {
			s.log.Log(ctx, level, "scheduler: collector run failed", "collector", c.Name(), "err", runErr)
		} else {
			s.log.Log(ctx, level, "scheduler: collector run degraded", "collector", c.Name(), "warning", res.Warning)
		}
	}
	if recErr := s.store.RecordRun(c.Name(), started, finished, runErr == nil,
		res.ItemsFetched, len(inserted), errStr); recErr != nil {
		s.log.Error("scheduler: record run failed", "collector", c.Name(), "err", recErr)
	}

	paused := false
	if runErr != nil {
		if fails, ferr := s.store.ConsecutiveFailures(c.Name()); ferr == nil && fails >= quietAfterFailures {
			reason := fmt.Sprintf("auto-paused after %d failed runs in a row; last error: %s", fails, errStr)
			if err := s.store.PauseSource(c.Name(), reason); err == nil {
				paused = true
				s.log.Warn("scheduler: source auto-paused after persistent failures",
					"collector", c.Name(), "consecutive_failures", fails)
			}
		}
	}
	s.sourceHealth(ctx, c.Name(), runErr == nil, paused, errStr)

	if len(inserted) > 0 {
		for _, err := range enrichFindings(s.store, inserted) {
			s.log.Warn("scheduler: enrichment failed", "collector", c.Name(), "err", err)
		}
		// Findings a suppression rule caught on arrival are kept as evidence
		// but never alerted on.
		var alert []models.Finding
		for _, f := range inserted {
			if f.Status == "new" {
				alert = append(alert, f)
			}
		}
		if len(alert) > 0 {
			s.dispatch(ctx, alert)
		}
		s.correlate(ctx)
	}
	return runErr
}

// dispatch sends findings to the notifier and marks them notified.
func (s *Scheduler) dispatch(ctx context.Context, findings []models.Finding) {
	s.notifier.Dispatch(ctx, findings)
	now := time.Now()
	for _, f := range findings {
		if err := s.store.MarkNotified(f.ID, now); err != nil {
			s.log.Error("scheduler: mark notified failed", "finding", f.ID, "err", err)
		}
	}
}

// correlate runs the correlation engines over recent findings. Correlated
// alerts become findings (source "correlation"), deduped and dispatched. It is
// a no-op when no correlator is configured.
func (s *Scheduler) correlate(ctx context.Context) {
	if s.correlator == nil {
		return
	}
	recent, err := s.store.FindingsSince(time.Now().Add(-correlationLookback))
	if err != nil {
		s.log.Error("scheduler: correlation load failed", "err", err)
		return
	}
	ids := make([]int64, 0, len(recent))
	for _, f := range recent {
		ids = append(ids, f.ID)
	}
	iocMap, ierr := s.store.IndicatorsByFindings(ids)
	if ierr != nil {
		s.log.Warn("scheduler: correlation indicator load failed", "err", ierr)
		iocMap = nil
	}
	now := time.Now()
	alerts, err := s.correlator.Correlate(recent, iocMap, now)
	if err != nil {
		s.log.Error("scheduler: correlation failed", "err", err)
		// alerts may still hold the smart-engine output; continue.
	}
	s.log.Info("scheduler: correlation evaluated",
		"recent_findings", len(recent), "alerts", len(alerts))
	if len(alerts) == 0 {
		return
	}
	cf := make([]models.Finding, 0, len(alerts))
	for _, a := range alerts {
		cf = append(cf, correlation.AlertToFinding(a, now))
	}
	inserted, err := s.store.InsertFindings(cf)
	if err != nil {
		s.log.Error("scheduler: correlation insert failed", "err", err)
		return
	}
	if len(inserted) > 0 {
		for _, err := range enrichFindings(s.store, inserted) {
			s.log.Warn("scheduler: correlation enrichment failed", "err", err)
		}
		s.log.Info("scheduler: correlation alerts raised", "count", len(inserted))
		s.dispatch(ctx, inserted)
	}
}

// safeRun calls c.Run and converts a panic into an error.
func safeRun(c collectors.Collector, runCtx context.Context,
	in collectors.Input) (res collectors.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("collector %s panicked: %v", c.Name(), r)
		}
	}()
	return c.Run(runCtx, in)
}

// jitter returns d adjusted by a random +/-10%.
func jitter(d time.Duration) time.Duration {
	factor := 0.9 + rand.Float64()*0.2
	return time.Duration(float64(d) * factor)
}

// backoffDuration is base * 2^attempt, capped.
func backoffDuration(attempt int, base, cap time.Duration) time.Duration {
	d := time.Duration(float64(base) * math.Pow(2, float64(attempt)))
	if d > cap || d <= 0 {
		return cap
	}
	return d
}

// sleep waits for d or ctx cancellation; it returns false if ctx was cancelled.
func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}
