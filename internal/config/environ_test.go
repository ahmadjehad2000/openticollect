package config

import (
	"os"
	"testing"
)

func TestRestoreEnv(t *testing.T) {
	t.Setenv("OTC_KEEP", "start")
	pristine := os.Environ()

	os.Setenv("OTC_KEEP", "changed")    // an override applied by a run
	os.Setenv("OTC_ADDED", "from-.env") // loaded from .env by a run
	t.Cleanup(func() { os.Unsetenv("OTC_ADDED") })

	RestoreEnv(pristine)
	if got := os.Getenv("OTC_KEEP"); got != "start" {
		t.Errorf("OTC_KEEP = %q, want start", got)
	}
	if _, ok := os.LookupEnv("OTC_ADDED"); ok {
		t.Error("a variable added after startup survived the restore")
	}
}

func TestSplitEnvWindowsDriveEntry(t *testing.T) {
	k, v, ok := splitEnv("=C:=C:\\work")
	if !ok || k != "=C:" || v != "C:\\work" {
		t.Errorf("got %q %q %v", k, v, ok)
	}
	if k, v, _ := splitEnv("A=b=c"); k != "A" || v != "b=c" {
		t.Errorf("got %q %q", k, v)
	}
}
