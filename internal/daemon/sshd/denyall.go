package sshd

import (
	"encoding/json"
	"errors"
)

// WriteDenyAll replaces the principals index with a disabled one and empties the tunnel table, so the principals helper
// refuses every certificate login. The daemon calls it when startup cannot open its state, before it exits (M-3): a
// stale index written earlier would otherwise keep answering. Entries that stayed valid stop at IndexOwnerTTL anyway.
func WriteDenyAll(p Paths, machineID string) error {
	if _, err := WriteIndex(p.Index(), Index{Version: IndexVersion, MachineID: machineID}); err != nil {
		return err
	}
	empty, err := json.Marshal(TunnelFile{Version: TunnelsVersion})
	if err != nil {
		return errors.New("tunnel table: " + err.Error())
	}
	_, err = writeIfChanged(p.Tunnels(), append(empty, '\n'), 0o644)
	return err
}
