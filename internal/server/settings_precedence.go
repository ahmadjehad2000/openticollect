package server

import (
	"log/slog"

	"openticollect/internal/store"
)

// Where a setting's value comes from. .env (or the process environment) is
// the base; the Settings page stores only the values that differ from it.
const (
	originDefault  = "default"
	originEnv      = "env"
	originSettings = "settings"
)

// SetBaseline installs the configuration as it stands before Settings-page
// overrides are applied: the process environment plus .env. Without it the
// server falls back to the environment it sees at New, which is correct when
// no overrides were applied (tests, a first run).
func (s *Server) SetBaseline(env map[string]string) { s.baseline = env }

// baseValue is what a field would be with no Settings-page override: its .env
// or environment value, else its default.
func baseValue(f settingField, baseline map[string]string) string {
	if v := baseline[f.Env]; v != "" {
		return v
	}
	return f.Default
}

// resolveSetting returns a field's effective value and where it comes from.
func resolveSetting(f settingField, baseline, stored map[string]string) (string, string) {
	if v, ok := stored[f.Env]; ok {
		if v == "" && f.Kind != "bool" && !f.Secret {
			// An empty override of a non-secret field means "unset": the
			// default applies, as config.Load would do.
			v = f.Default
		}
		return v, originSettings
	}
	if v := baseline[f.Env]; v != "" {
		return v, originEnv
	}
	return f.Default, originDefault
}

// settingKeysMigratedFlag marks that stored settings were reconciled once
// against .env. Saves before 0.9.0's fix stored every field, which froze
// whatever .env held at that moment into the database.
const settingKeysMigratedFlag = "settings_reconciled_v1"

// ReconcileStoredSettings cleans up and reports Settings-page overrides at
// startup, before they are applied.
//
// Once per database it removes overrides that a save made before this fix
// stored by accident: a value equal to what .env (or the default) already
// gives, and an empty non-secret value where .env has one. The old save wrote
// every field, so such rows almost never reflect a choice, and an empty
// TOR_PROXY row hiding the .env value is exactly how they hurt.
//
// Every run it logs each remaining override that hides a different .env
// value, so the two places never disagree silently.
func ReconcileStoredSettings(st *store.Store, baseline map[string]string, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	stored, err := st.AllSettings()
	if err != nil {
		log.Warn("settings: read overrides failed", "err", err)
		return
	}
	state := st.StateFor("_system")
	if _, done := state.Get(settingKeysMigratedFlag); !done {
		for _, g := range settingGroups {
			for _, f := range g.Fields {
				v, ok := stored[f.Env]
				if !ok {
					continue
				}
				redundant := v == baseValue(f, baseline)
				stale := !f.Secret && v == "" && baseline[f.Env] != ""
				if !redundant && !stale {
					continue
				}
				if err := st.DeleteSetting(f.Env); err != nil {
					log.Warn("settings: remove stale override failed", "key", f.Env, "err", err)
					continue
				}
				delete(stored, f.Env)
				log.Info("settings: removed a stored value so .env applies", "key", f.Env,
					"reason", map[bool]string{true: "same as .env or default", false: "empty, while .env sets it"}[redundant])
			}
		}
		if err := state.Set(settingKeysMigratedFlag, "1"); err != nil {
			log.Warn("settings: record reconciliation failed", "err", err)
		}
	}
	for _, g := range settingGroups {
		for _, f := range g.Fields {
			v, ok := stored[f.Env]
			if ok && baseline[f.Env] != "" && v != baseline[f.Env] {
				log.Warn("settings: the Settings page value overrides .env; change it there or use Reset to .env",
					"key", f.Env)
			}
		}
	}
}
