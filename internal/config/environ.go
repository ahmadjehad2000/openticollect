package config

import (
	"os"
	"strings"
)

// splitEnv splits a KEY=value entry. On Windows, os.Environ also lists
// per-drive entries such as "=C:=C:\\work", whose key starts with '=', so the
// separator is searched from the second byte.
func splitEnv(kv string) (string, string, bool) {
	if i := strings.IndexByte(kv[min(1, len(kv)):], '='); i >= 0 {
		i += min(1, len(kv))
		return kv[:i], kv[i+1:], true
	}
	return "", "", false
}

// Environ returns the current process environment as a map.
func Environ() map[string]string {
	out := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := splitEnv(kv); ok {
			out[k] = v
		}
	}
	return out
}

// RestoreEnv puts the process environment back to pristine, an os.Environ
// snapshot taken at startup: variables added since are removed and changed
// ones are reset.
//
// The service restarts in-process after a settings save. Without this, the
// previous run's .env values and Settings-page overrides would still be in
// the environment, so an edited .env would not be read again (godotenv never
// replaces a variable that is already set) and a removed override would live
// on until the process exits.
func RestoreEnv(pristine []string) {
	want := map[string]string{}
	for _, kv := range pristine {
		if k, v, ok := splitEnv(kv); ok {
			want[k] = v
		}
	}
	for k := range Environ() {
		if strings.HasPrefix(k, "=") {
			continue // Windows per-drive entries; never touched
		}
		if _, keep := want[k]; !keep {
			os.Unsetenv(k)
		}
	}
	for k, v := range want {
		if strings.HasPrefix(k, "=") {
			continue
		}
		if cur, ok := os.LookupEnv(k); !ok || cur != v {
			os.Setenv(k, v)
		}
	}
}
