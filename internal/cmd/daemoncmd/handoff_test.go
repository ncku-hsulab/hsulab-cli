package daemoncmd

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
)

func TestLocalHandoff(t *testing.T) {
	for _, scenario := range []string{"success", "stop", "start", "stale"} {
		t.Run(scenario, func(t *testing.T) {
			l := service.LayoutFor("linux", t.TempDir())
			st, err := core.OpenSettings(l.SettingsPath())
			if err != nil {
				t.Fatal(err)
			}
			if err = st.Update(func(s *core.Settings) {
				s.MachineID = "gpu"
				s.OwnerUserID = "portal"
				s.OwnerAccount = "old"
				s.OwnerUID = 1001
				s.AutoUpdate = false
			}); err != nil {
				t.Fatal(err)
			}
			before := st.Get()
			want := st.Get()
			target := OwnerIdentity{Account: "new", UID: 1002}
			starts := 0
			stop := func(context.Context) error {
				if scenario == "stop" {
					return errors.New("stop")
				}
				return nil
			}
			start := func(context.Context) error {
				starts++
				if scenario == "start" && starts == 1 {
					return errors.New("start")
				}
				return nil
			}
			if scenario == "stale" {
				before.OwnerAccount = "wrong"
			}
			err = handoff(l, before, target, stop, start)
			if scenario == "success" {
				want.OwnerUID = 1002
				want.OwnerAccount = "new"
			}
			if (err == nil) != (scenario == "success") || starts != map[string]int{"success": 1, "stop": 0, "start": 2, "stale": 1}[scenario] {
				t.Fatal(err, starts)
			}
			got, err := core.OpenSettings(l.SettingsPath())
			if err != nil || !reflect.DeepEqual(got.Get(), want) {
				t.Fatal("unexpected settings", err)
			}
		})
	}
}
