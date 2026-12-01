package forward

import (
	"fmt"

	"github.com/ncku-hsulab/hsulab-cli/internal/names"
)

// errBadName refuses a machine or service name that is not one DNS label. Such a name would become part of a
// hosts-file line, so it is refused at every entry point, before any state changes.
func errBadName(kind, name string) error {
	return fmt.Errorf("%s 名稱 %q 不合法：只能使用英文字母、數字與連字號（不可含空白、點或 #）", kindZh(kind), name)
}

// kindZh names a kind of name for the person reading the message.
func kindZh(kind string) string {
	if kind == "service" {
		return "服務"
	}
	return "機器"
}

// checkMachineNames checks a machine name and each service name on it.
func checkMachineNames(machine string, services []Service) error {
	if !names.ValidLabel(machine) {
		return errBadName("machine", machine)
	}
	for _, s := range services {
		if !names.ValidLabel(s.Name) {
			return errBadName("service", s.Name)
		}
	}
	return nil
}
