package collectors

import (
	"testing"

	"openticollect/internal/version"
)

// A settings restart runs in-process, so clearing HTTP_USER_AGENT must
// restore the default instead of keeping the previous override.
func TestSetUserAgentResetsOnEmpty(t *testing.T) {
	t.Cleanup(func() { SetUserAgent("") })

	if got := UserAgent(); got != version.String() {
		t.Fatalf("default UserAgent() = %q, want %q", got, version.String())
	}
	SetUserAgent("Mozilla/5.0 test")
	if got := UserAgent(); got != "Mozilla/5.0 test" {
		t.Fatalf("after override UserAgent() = %q", got)
	}
	SetUserAgent("")
	if got := UserAgent(); got != version.String() {
		t.Fatalf("after clearing UserAgent() = %q, want default %q", got, version.String())
	}
}
