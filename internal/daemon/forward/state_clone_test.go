package forward

import "testing"

// A snapshot must carry every field of the state: the local port overrides are read through Snapshot,
// so dropping them silently ignored `hsulab connect service mount <svc> --port <p>` (fixed in cloneState).
func TestCloneStateKeepsLocalPorts(t *testing.T) {
	st := State{Version: stateVersion, Disabled: []string{"a/web"}, LocalPorts: map[string]int{"a/web": 18888}}
	got := cloneState(st)
	if got.LocalPorts["a/web"] != 18888 {
		t.Fatalf("local port override lost: %+v", got.LocalPorts)
	}
	got.LocalPorts["a/web"] = 1
	if st.LocalPorts["a/web"] != 18888 {
		t.Fatal("the snapshot must not share the map with the state")
	}
}
