package netcheck

import (
	"net/netip"
	"testing"
)

func TestClassifyPrefersMostSpecificNetwork(t *testing.T) {
	networks := ParseNetworks(map[string]string{"10.70.0.0/16": "lab", "10.70.20.0/24": "gpu", "bad": "x"})
	if len(networks) != 2 || networks[0].Label != "gpu" {
		t.Fatalf("%+v", networks)
	}
	c := Classify("eth0", netip.MustParseAddr("10.70.20.5"), networks, false)
	if !c.Approved || c.Label != "gpu" {
		t.Fatalf("%+v", c)
	}
	if Classify("eth0", netip.MustParseAddr("192.168.1.5"), networks, false).Approved {
		t.Fatal("unapproved address accepted")
	}
	if !Classify("eth0", netip.MustParseAddr("192.168.1.5"), networks, true).Approved {
		t.Fatal("allow-any not honored")
	}
}
