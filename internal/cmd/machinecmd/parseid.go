package machinecmd

import (
	"github.com/google/uuid"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
)

// parseID validates a UUID path parameter.
func parseID(s string) (connectapi.Id, error) {
	id, err := uuid.Parse(s)
	if err != nil {
		return connectapi.Id{}, err
	}
	return id, nil
}
