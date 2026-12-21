package server

import (
	"net/url"
	"strings"
	"testing"
)

// A save stores only values that differ from .env; saving the .env value
// back, or ticking Reset to .env, removes the override.
func TestSettingsSaveStoresOnlyChanges(t *testing.T) {
	t.Setenv("TOR_PROXY", "socks5://127.0.0.1:9050")
	e := newTestEnv(t, nil)

	stored := func() (string, bool) {
		all, _ := e.store.AllSettings()
		v, ok := all["TOR_PROXY"]
		return v, ok
	}
	e.do(t, "POST", "/settings", url.Values{"TOR_PROXY": {"socks5://127.0.0.1:9050"}, "LOG_LEVEL": {"info"}})
	if v, ok := stored(); ok {
		t.Fatalf("saving the .env value stored an override %q", v)
	}
	if all, _ := e.store.AllSettings(); len(all) != 0 {
		t.Fatalf("an unchanged form stored %v; want nothing", all)
	}

	e.do(t, "POST", "/settings", url.Values{"TOR_PROXY": {"socks5://tor:9050"}})
	if v, ok := stored(); !ok || v != "socks5://tor:9050" {
		t.Fatalf("a changed value was not stored: %q %v", v, ok)
	}
	_, body := e.do(t, "GET", "/settings", nil)
	if !strings.Contains(body, "Set here, overrides .env") || !strings.Contains(body, `name="TOR_PROXY__reset"`) {
		t.Error("the page does not say the stored value overrides .env, or offers no reset")
	}

	e.do(t, "POST", "/settings", url.Values{"TOR_PROXY": {"socks5://tor:9050"}, "TOR_PROXY__reset": {"1"}})
	if v, ok := stored(); ok {
		t.Fatalf("Reset to .env kept %q", v)
	}
	_, body = e.do(t, "GET", "/settings", nil)
	if !strings.Contains(body, `title="Comes from .env or the environment.">.env</span>`) {
		t.Error("after reset the row does not show .env as the source")
	}
}

// The reported failure: a save made while .env had no TOR_PROXY stored it
// empty, and that empty row then hid the value added to .env later.
func TestReconcileRemovesFrozenOverrides(t *testing.T) {
	e := newTestEnv(t, nil)
	for k, v := range map[string]string{
		"TOR_PROXY":   "",                    // frozen empty; .env now sets it
		"LOG_LEVEL":   "info",                // same as the default
		"WEBHOOK_URL": "https://hooks.local", // a real choice
		"SMTP_PASS":   "",                    // a cleared secret: kept
	} {
		if err := e.store.PutSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	baseline := map[string]string{"TOR_PROXY": "socks5://127.0.0.1:9050", "SMTP_PASS": "x"}
	ReconcileStoredSettings(e.store, baseline, nil)

	all, _ := e.store.AllSettings()
	if _, ok := all["TOR_PROXY"]; ok {
		t.Error("the frozen empty TOR_PROXY still hides .env")
	}
	if _, ok := all["LOG_LEVEL"]; ok {
		t.Error("an override equal to the default was kept")
	}
	if all["WEBHOOK_URL"] != "https://hooks.local" {
		t.Error("a real override was removed")
	}
	if _, ok := all["SMTP_PASS"]; !ok {
		t.Error("a cleared secret was removed, so the .env secret would come back")
	}

	// The cleanup runs once: a deliberate empty value saved later stays.
	e.store.PutSetting("TOR_PROXY", "")
	ReconcileStoredSettings(e.store, baseline, nil)
	if all, _ = e.store.AllSettings(); !hasKey(all, "TOR_PROXY") {
		t.Error("the cleanup ran again and removed a later deliberate value")
	}
}

func hasKey(m map[string]string, k string) bool { _, ok := m[k]; return ok }

func TestResolveSettingOrigin(t *testing.T) {
	f := settingField{Env: "ENABLE_AHMIA", Kind: "bool", Default: "true"}
	for _, c := range []struct {
		baseline, stored map[string]string
		value, origin    string
	}{
		{nil, nil, "true", originDefault},
		{map[string]string{"ENABLE_AHMIA": "false"}, nil, "false", originEnv},
		{map[string]string{"ENABLE_AHMIA": "false"}, map[string]string{"ENABLE_AHMIA": "true"}, "true", originSettings},
	} {
		v, o := resolveSetting(f, c.baseline, c.stored)
		if v != c.value || o != c.origin {
			t.Errorf("baseline=%v stored=%v: got %q from %s, want %q from %s", c.baseline, c.stored, v, o, c.value, c.origin)
		}
	}
}
