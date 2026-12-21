//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// serviceName is the Windows service name; torServiceName is the one that
// "tor.exe --service install" registers.
const (
	serviceName    = "openticollect"
	torServiceName = "tor"
)

func isWindowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// runService runs serve under the service manager until it asks to stop.
func runService(serve func(context.Context) error) error {
	return svc.Run(serviceName, &serviceHandler{serve: serve})
}

type serviceHandler struct {
	serve func(context.Context) error
}

func (h *serviceHandler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.serve(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 30000}
				cancel()
				if err := <-done; err != nil {
					return true, 1
				}
				return false, 0
			}
		case err := <-done:
			// serve ended on its own: a startup failure. A non-zero exit
			// makes the service manager apply the restart policy.
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				logError(err)
				return true, 1
			}
			return false, 0
		}
	}
}

func logError(err error) {
	if f, ferr := os.OpenFile(filepath.Join("data", "openticollect.log"),
		os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); ferr == nil {
		fmt.Fprintf(f, `{"time":%q,"level":"ERROR","msg":"service stopped","err":%q}`+"\n",
			time.Now().Format(time.RFC3339), err.Error())
		f.Close()
	}
}

// serviceCommand handles "openticollect service <install|uninstall|start|stop|status>".
func serviceCommand(args []string) int {
	if len(args) == 0 {
		serviceUsage()
		return 2
	}
	var err error
	switch args[0] {
	case "install":
		fs := flag.NewFlagSet("install", flag.ContinueOnError)
		depends := fs.String("depends", "", `start after this service, e.g. "tor"`)
		dir := fs.String("dir", "", "folder with .env and data\\ (default: the current folder)")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		err = installService(*dir, *depends)
	case "uninstall":
		err = uninstallService()
	case "start":
		err = startService()
	case "stop":
		err = stopService()
	case "status":
		err = serviceStatus()
	default:
		serviceUsage()
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "openticollect service "+args[0]+":", err)
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			fmt.Fprintln(os.Stderr, "Run this from a terminal opened with \"Run as administrator\".")
		}
		return 1
	}
	return 0
}

func serviceUsage() {
	fmt.Fprintln(os.Stderr, `usage: openticollect service <command>

  install [-dir folder] [-depends tor]
            register openTIcollect as a Windows service that starts with
            Windows and restarts if it stops. -dir is the folder with .env
            and data\ (default: the current folder). -depends tor starts it
            after the Tor service.
  uninstall remove the service (data and .env are kept)
  start     start the service
  stop      stop the service
  status    show whether it is running

Run these from a terminal opened with "Run as administrator".`)
}

func installService(dir, depends string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return err
	}
	if dir == "" {
		if dir, err = os.Getwd(); err != nil {
			return err
		}
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, ".env")); err != nil {
		fmt.Fprintf(os.Stderr, "note: no .env in %s; the service will use defaults and the Settings page.\n", dir)
	}

	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		s.Close()
		return fmt.Errorf("service %q is already installed; run \"openticollect service uninstall\" first", serviceName)
	}
	cfg := mgr.Config{
		DisplayName: "openTIcollect",
		Description: "Self-hosted brand, domain and leak monitoring. Web console on the address in LISTEN_ADDR.",
		StartType:   mgr.StartAutomatic,
	}
	if depends != "" {
		cfg.Dependencies = []string{depends}
	}
	s, err := m.CreateService(serviceName, exe, cfg, "-dir", dir)
	if err != nil {
		return err
	}
	defer s.Close()
	// Restart after 10 s, three times; the count resets after a day.
	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}
	if err := s.SetRecoveryActions(actions, uint32((24 * time.Hour).Seconds())); err != nil {
		return fmt.Errorf("installed, but setting the restart policy failed: %w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("installed, but setting the restart policy failed: %w", err)
	}
	fmt.Printf("Installed service %q.\n  program: %s\n  folder:  %s\n", serviceName, exe, dir)
	if depends != "" {
		fmt.Printf("  starts after: %s\n", depends)
	}
	fmt.Println(`Start it now with "openticollect service start". Logs: ` + filepath.Join(dir, "data", "openticollect.log"))
	return nil
}

func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("service %q is not installed", serviceName)
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		if err := waitFor(s, svc.Stop, svc.Stopped); err != nil {
			return err
		}
	}
	if err := s.Delete(); err != nil {
		return err
	}
	fmt.Printf("Removed service %q. Your .env and data folder are untouched.\n", serviceName)
	return nil
}

func startService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("service %q is not installed", serviceName)
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		return err
	}
	fmt.Println("Started.")
	return nil
}

func stopService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("service %q is not installed", serviceName)
	}
	defer s.Close()
	if err := waitFor(s, svc.Stop, svc.Stopped); err != nil {
		return err
	}
	fmt.Println("Stopped.")
	return nil
}

func serviceStatus() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		fmt.Println("not installed")
		return nil
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return err
	}
	names := map[svc.State]string{svc.Stopped: "stopped", svc.StartPending: "starting", svc.StopPending: "stopping",
		svc.Running: "running", svc.ContinuePending: "resuming", svc.PausePending: "pausing", svc.Paused: "paused"}
	fmt.Println(names[st.State])
	return nil
}

// waitFor sends cmd and waits up to 40 s for the service to reach state.
func waitFor(s *mgr.Service, cmd svc.Cmd, state svc.State) error {
	st, err := s.Control(cmd)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(40 * time.Second)
	for st.State != state {
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for the service to reach state %d", state)
		}
		time.Sleep(300 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return err
		}
	}
	return nil
}
