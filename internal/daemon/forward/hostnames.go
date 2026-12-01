package forward

import (
	"fmt"

	"github.com/ncku-hsulab/hsulab-cli/internal/names"
)

// errBadName refuses a machine or service name that is not one DNS label. Such a name would become part of a
// hosts-file line, so it is refused at every entry point, before any state changes.
func errBadName(kind, name string) error {
	return fmt.Errorf("%s name %q is not valid: use letters, digits and hyphens (no spaces, dots or #)", kind, name)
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
