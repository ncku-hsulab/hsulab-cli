package route

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/fsutil"
)

const (
	kindTemporary = "temporary"
	kindService   = "service"
)

// exposeRecord is what this computer remembers about one of its exposures, so `expose list`
// and `expose stop` work without asking which route was meant. The Portal stays the source of
// truth for the route itself.
type exposeRecord struct {
	RouteID   string     `json:"routeId"`
	Hostname  string     `json:"hostname"`
	URL       string     `json:"url"`
	Kind      string     `json:"kind"`
	Upstream  string     `json:"upstream"`
	Device    string     `json:"device"`
	PID       int        `json:"pid,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
	Agent     *agentUnit `json:"agent,omitempty"`
	// Connect is the machine service the route uses, put back when the exposure stops.
	Connect *connectService `json:"connect,omitempty"`
}

var routeIDPattern = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

// exposeDir holds one JSON file per exposure: <config dir>/expose/<route id>.json.
func exposeDir() (string, error) {
	dir, err := config.Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "expose"), nil
}

func recordPath(routeID string) (string, error) {
	if !routeIDPattern.MatchString(routeID) {
		return "", fmt.Errorf("invalid route id %q", routeID)
	}
	dir, err := exposeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, routeID+".json"), nil
}

func saveRecord(r exposeRecord) error {
	path, err := recordPath(r.RouteID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, append(data, '\n'), 0o600)
}

func removeRecord(routeID string) error {
	path, err := recordPath(routeID)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func loadRecord(routeID string) (*exposeRecord, error) {
	path, err := recordPath(routeID)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r := &exposeRecord{}
	return r, json.Unmarshal(data, r)
}

// loadRecords returns this computer's exposures, oldest first. Temporary ones whose process
// is gone are dropped (their route expires on its own).
func loadRecords() ([]exposeRecord, error) {
	dir, err := exposeDir()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var records []exposeRecord
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || filepath.Ext(name) != ".json" {
			continue
		}
		r, err := loadRecord(name[:len(name)-len(".json")])
		if err != nil {
			continue
		}
		if r.Kind == kindTemporary && !processAlive(r.PID) {
			_ = removeRecord(r.RouteID)
			continue
		}
		records = append(records, *r)
	}
	sort.Slice(records, func(i, j int) bool { return records[i].CreatedAt.Before(records[j].CreatedAt) })
	return records, nil
}
