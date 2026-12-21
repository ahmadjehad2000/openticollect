// Command server is the openTIcollect entrypoint: it wires config, store,
// collectors, scheduler, notifier, and the web server, with graceful shutdown.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"openticollect/internal/collectors"
	"openticollect/internal/config"
	"openticollect/internal/correlation"
	"openticollect/internal/logbuf"
	"openticollect/internal/notifier"
	"openticollect/internal/scheduler"
	"openticollect/internal/server"
	"openticollect/internal/store"
	"openticollect/internal/version"
)

// errRestart is returned by run when a settings save asks for a restart.
var errRestart = errors.New("restart requested")

// schedulerStopTimeout bounds how long shutdown waits for in-flight collector
// runs to notice cancellation before the store is closed.
const schedulerStopTimeout = 15 * time.Second

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "-version", "--version", "version":
			fmt.Println(version.String())
			return
		case "service":
			os.Exit(serviceCommand(os.Args[2:]))
		}
	}
	// -dir is where .env and data/ live. The Windows service passes it,
	// because services start in C:\Windows\System32.
	if dir := argValue(os.Args[1:], "-dir"); dir != "" {
		if err := os.Chdir(dir); err != nil {
			fmt.Fprintf(os.Stderr, "openticollect: -dir %s: %v\n", dir, err)
			os.Exit(1)
		}
	}

	if isWindowsService() {
		// A service has no console: log to data/openticollect.log.
		logOut = newRotatingFile(filepath.Join("data", "openticollect.log"), 10<<20, 3)
		slog.SetDefault(slog.New(slog.NewJSONHandler(logOut, nil)))
		if err := runService(serve); err != nil {
			slog.Error("service failed", "err", err)
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx); err != nil {
		slog.Error("startup failed", "err", err)
		os.Exit(1)
	}
}

// logOut receives the application log: stdout, or a file under a service.
var logOut io.Writer = os.Stdout

// serve runs openTIcollect until ctx is cancelled, restarting in-process
// after each settings save.
func serve(ctx context.Context) error {
	// The log buffer outlives restarts so the Logs page keeps its history.
	logs := logbuf.New(500)
	// The environment the process started with. Each run starts from it, so
	// .env is read again after a settings restart and removed overrides go.
	pristine := os.Environ()
	for {
		config.RestoreEnv(pristine)
		err := run(ctx, logs)
		if errors.Is(err, errRestart) {
			// Restart in-process: run builds config, store, scheduler and server
			// again from scratch. This works the same on every OS (Windows has
			// no exec), keeps the PID, and so does not confuse service managers.
			continue
		}
		return err
	}
}

// argValue returns the value after flag in args ("-dir x" or "-dir=x").
func argValue(args []string, flag string) string {
	for i, a := range args {
		if a == flag || a == "-"+flag {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if v, ok := strings.CutPrefix(a, flag+"="); ok {
			return v
		}
		if v, ok := strings.CutPrefix(a, "-"+flag+"="); ok {
			return v
		}
	}
	return ""
}

func run(ctx context.Context, logs *logbuf.Buffer) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	st, err := store.Open(cfg.DatabasePath)
	if err != nil {
		if uid := os.Getuid(); uid > 0 {
			// The usual cause in Docker: a bind-mounted directory owned by
			// root while the container runs as uid 10001.
			return fmt.Errorf("store: %w (check that the directory of %s is writable by uid %d)",
				err, cfg.DatabasePath, uid)
		}
		return fmt.Errorf("store: %w", err)
	}
	defer st.Close()

	// baseline is the configuration before Settings-page overrides: the
	// environment plus .env (config.Load has just read it). The Settings page
	// compares against it, so it stores only real changes.
	baseline := config.Environ()
	// Logged before the configured logger exists, but in the same format and
	// to the same places (Logs page, service log file).
	server.ReconcileStoredSettings(st, baseline,
		slog.New(logs.Handler(slog.NewJSONHandler(logOut, nil))))

	// Overlay settings persisted via the Settings page on top of the
	// environment, then reload so the merged config is authoritative.
	if overrides, err := st.AllSettings(); err == nil && len(overrides) > 0 {
		for k, v := range overrides {
			if k == "DATABASE_PATH" || k == "LISTEN_ADDR" {
				continue
			}
			os.Setenv(k, v)
		}
		if reloaded, rerr := config.Load(); rerr == nil {
			cfg = reloaded
		} else {
			slog.Warn("settings overrides invalid; using environment config", "err", rerr)
		}
	}

	log := slog.New(logs.Handler(slog.NewJSONHandler(logOut, &slog.HandlerOptions{
		Level: logLevel(cfg.LogLevel),
	})))
	slog.SetDefault(log)
	log.Info("starting openTIcollect", "version", version.Version, "addr", cfg.ListenAddr, "tls", cfg.TLS())
	if cfg.ExposedWithoutAuth() {
		log.Warn("SECURITY: listening on " + cfg.ListenAddr + " with no password. Anyone who can reach " +
			"this port can read leaked credentials and change alert routing. Set BASIC_AUTH_USER and " +
			"BASIC_AUTH_PASS, or bind LISTEN_ADDR to 127.0.0.1.")
	}
	collectors.SetUserAgent(cfg.UserAgent)
	collectors.SetIPv4Only(cfg.NetworkIPv4Only)

	var sinks []notifier.Sink
	if wh := notifier.NewWebhookSink(cfg.WebhookURL, cfg.WebhookSecret,
		cfg.WebhookMinSeverity, collectors.DefaultHTTPClient()); wh != nil {
		sinks = append(sinks, wh)
	}
	if em := notifier.NewEmailSink(cfg.SMTPHost, cfg.SMTPPort, cfg.SMTPUser,
		cfg.SMTPPass, cfg.SMTPFrom, cfg.SMTPTo, cfg.EmailMinSeverity); em != nil {
		sinks = append(sinks, em)
	}
	n := notifier.New(log, sinks...)

	allCols := collectors.All(cfg)
	var active []collectors.Collector
	for _, c := range allCols {
		if c.Enabled(cfg) {
			active = append(active, c)
		}
	}
	log.Info("collectors registered", "total", len(allCols), "active", len(active))

	var torClient *http.Client
	if cfg.TorProxy != "" {
		tc, err := collectors.TorClient(cfg.TorProxy)
		if err != nil {
			log.Warn("tor client unavailable; onion watchlist disabled", "err", err)
		} else {
			torClient = tc
			log.Info("tor client configured", "proxy", cfg.TorProxy)
		}
	}

	corr := correlation.NewRunner(st)
	sched := scheduler.New(cfg, st, n, active, corr,
		collectors.DefaultHTTPClient(), torClient, log)

	srv, err := server.New(cfg, st, sched, allCols, log, logs)
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}
	srv.SetBaseline(baseline)

	schedCtx, stopSched := context.WithCancel(ctx)
	defer stopSched()
	schedDone := make(chan struct{})
	go func() {
		defer close(schedDone)
		sched.Run(schedCtx)
	}()

	httpSrv := &http.Server{Addr: cfg.ListenAddr, Handler: srv}

	// A settings save persists overrides to the DB, then calls this. run then
	// winds everything down and returns errRestart, and main runs it again so
	// the new configuration is applied cleanly.
	restartReq := make(chan struct{}, 1)
	srv.SetRestart(func() {
		time.Sleep(700 * time.Millisecond) // let the HTTP response flush
		select {
		case restartReq <- struct{}{}:
		default: // a restart is already pending
		}
	})

	listenErr := make(chan error, 1)
	go func() {
		log.Info("http server listening", "addr", cfg.ListenAddr)
		var err error
		if cfg.TLS() {
			err = httpSrv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
		} else {
			err = httpSrv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			listenErr <- err
		}
	}()

	var result error
	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case <-restartReq:
		log.Info("restarting to apply settings")
		result = errRestart
	case err := <-listenErr:
		log.Error("http server error", "err", err)
		result = fmt.Errorf("http: %w", err)
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutCtx); err != nil && result == nil {
		result = fmt.Errorf("http shutdown: %w", err)
	}

	// Stop the scheduler and wait for in-flight runs before the deferred
	// store close, so no collector writes to a closed database.
	stopSched()
	select {
	case <-schedDone:
	case <-time.After(schedulerStopTimeout):
		log.Warn("scheduler did not stop in time; continuing", "timeout", schedulerStopTimeout)
	}
	return result
}

func logLevel(s string) slog.Level {
	switch s {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
