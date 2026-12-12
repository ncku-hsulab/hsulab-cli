//go:build connect2 && darwin

package mesh

import (
	"strings"
	"testing"
)

func TestMeshDNSMacTemporary(t *testing.T) {
	key, s, err := macDNSConfig("utun23", 51234)
	if err != nil || !strings.HasSuffix(s, "add "+key+" temporary\n") || !strings.Contains(s, "ServerPort # 51234") || !strings.Contains(s, "SupplementalMatchDomains * hsulab.internal\n") || !strings.Contains(s, "SearchDomains * hsulab.internal\n") {
		t.Fatal("unscoped or persistent DNS registration")
	}
	for _, name := range []string{"", "en0", "utun0\nquit", "utun"} {
		if _, _, e := macDNSConfig(name, 51234); e == nil {
			t.Fatal("accepted foreign interface")
		}
	}
}
