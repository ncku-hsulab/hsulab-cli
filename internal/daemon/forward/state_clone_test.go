package forward

import "testing"

// Cloning a state copies the machine addresses and the trust pins: changing the copy changes nothing else.
func TestCloneStateCopiesAddressesAndPins(t *testing.T) {
	st := State{
		Version:    stateVersion,
		Machines:   []Entry{{MachineID: "a", Addr: "127.77.0.2"}},
		Disabled:   []string{"a/web"},
		TargetKeys: map[string]string{"a": "pin"},
	}
	got := cloneState(st)
	got.Machines[0].Addr = "127.77.0.9"
	got.Disabled[0] = "b/web"
	got.TargetKeys["a"] = "other"
	if st.Machines[0].Addr != "127.77.0.2" || st.Disabled[0] != "a/web" || st.TargetKeys["a"] != "pin" {
		t.Fatalf("clone shares memory with the original: %+v", st)
	}
}
