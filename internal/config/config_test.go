package config

import "testing"

func TestNormalizeOrigin(t *testing.T) {
	good := map[string]string{
		"https://portal.hsulab.net/": "https://portal.hsulab.net",
		"http://localhost:5173":      "http://localhost:5173",
		"http://portal.test":         "http://portal.test",
	}
	for in, want := range good {
		if got, err := NormalizeOrigin(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"http://portal.hsulab.net", "https://portal.hsulab.net/api", "portal", "ftp://x"} {
		if _, err := NormalizeOrigin(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
