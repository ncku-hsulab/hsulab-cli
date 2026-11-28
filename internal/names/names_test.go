package names

import (
	"regexp"
	"testing"
)

func TestLabelIsAValidDNSLabel(t *testing.T) {
	pattern := regexp.MustCompile(`^[a-z]+-[0-9a-f]{8}$`)
	seen := map[string]bool{}
	for range 200 {
		label, err := Label()
		if err != nil {
			t.Fatal(err)
		}
		if !pattern.MatchString(label) || len(label) > 63 {
			t.Fatalf("invalid label %q", label)
		}
		seen[label] = true
	}
	if len(seen) < 195 {
		t.Fatalf("labels repeat too often: %d unique of 200", len(seen))
	}
}
