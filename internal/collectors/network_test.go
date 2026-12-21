package collectors

import "testing"

func TestIPv4OnlyDialNetwork(t *testing.T) {
	t.Cleanup(func() { SetIPv4Only(false) })
	for _, on := range []bool{false, true} {
		SetIPv4Only(on)
		for network, want := range map[string]string{"tcp": "tcp", "tcp6": "tcp6", "tcp4": "tcp4", "udp": "udp"} {
			if on && (network == "tcp" || network == "tcp6") {
				want = "tcp4"
			}
			if got := dialNetwork(network); got != want {
				t.Errorf("ipv4Only=%v: dialNetwork(%q) = %q, want %q", on, network, got, want)
			}
		}
	}
}
