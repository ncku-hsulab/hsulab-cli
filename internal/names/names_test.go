package names

import (
	"regexp"
	"strings"
	"testing"
)

// Names that could smuggle a second hosts-file line, a comment or a second name are refused.
func TestValidLabelRefusesHostsInjection(t *testing.T) {
	for _, ok := range []string{"gpu1", "a", "jupyter-2", "otter-3f9a1c2e", strings.Repeat("a", 63)} {
		if !ValidLabel(ok) {
			t.Errorf("valid label %q refused", ok)
		}
	}
	for _, bad := range []string{
		"", "a b", "gpu1\n127.0.0.1 evil.example", "gpu1\r\n", "x#", "# x", "a\tb", "-a", "a-", "A",
		"a.b", "a_b", "é", " ", "a\x00b", strings.Repeat("a", 64), "gpu1 127.0.0.1",
	} {
		if ValidLabel(bad) {
			t.Errorf("hosts-unsafe label %q accepted", bad)
		}
	}
}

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
