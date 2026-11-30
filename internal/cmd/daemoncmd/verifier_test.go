package daemoncmd

import "testing"

func TestVerifierForDerivesTheRPIDFromTheStoredOrigin(t *testing.T) {
	cases := []struct {
		origin, rpID string
		origins      []string
	}{
		{"", "portal.hsulab.net", []string{"https://portal.hsulab.net"}},
		{"https://portal.hsulab.net", "portal.hsulab.net", []string{"https://portal.hsulab.net"}},
		{"http://localhost:5173", "localhost", []string{"http://localhost:5173"}},
		{"http://127.0.0.1:8443", "127.0.0.1", []string{"http://127.0.0.1:8443"}},
		{"https://portal.hsulab.net/", "portal.hsulab.net", []string{"https://portal.hsulab.net"}},
	}
	for _, c := range cases {
		v, err := verifierFor(c.origin)
		if err != nil {
			t.Errorf("%q: %v", c.origin, err)
			continue
		}
		if v.RPID != c.rpID || len(v.Origins) != 1 || v.Origins[0] != c.origins[0] {
			t.Errorf("%q: got RPID %q origins %v; want %q %v", c.origin, v.RPID, v.Origins, c.rpID, c.origins)
		}
	}
}

func TestVerifierForRefusesOtherOrigins(t *testing.T) {
	for _, bad := range []string{
		"http://portal.example",          // plain http only for loopback
		"https://portal.example/path",    // an origin has no path
		"https://portal.example?x=1",     // nor a query
		"ftp://portal.example",           // scheme
		"portal.hsulab.net",              // no scheme
		"https://user@portal.hsulab.net", // no userinfo
	} {
		if _, err := verifierFor(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}
