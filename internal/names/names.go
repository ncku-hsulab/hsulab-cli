// Package names generates readable hostname labels such as "otter-3f9a1c2e".
package names

import (
	"crypto/rand"
	"encoding/hex"
	"math/big"
)

// words are short, neutral English nouns; all are valid DNS labels and none collide with the
// Portal's reserved labels.
var words = []string{
	"acorn", "amber", "anchor", "aspen", "atlas", "badger", "basil", "beacon", "birch", "bison",
	"breeze", "brook", "cedar", "cinder", "clover", "comet", "coral", "crane", "delta", "dune",
	"echo", "ember", "falcon", "fern", "fjord", "flint", "gecko", "glade", "granite", "harbor",
	"hazel", "heron", "indigo", "iris", "jade", "juniper", "kelp", "kestrel", "koala", "lagoon",
	"lark", "lemur", "lotus", "lynx", "maple", "marble", "meadow", "mesa", "moss", "nebula",
	"nimbus", "oak", "onyx", "orbit", "otter", "panda", "pebble", "pine", "plume", "prism",
	"quartz", "quill", "raven", "reef", "ridge", "river", "robin", "saffron", "sage", "sequoia",
	"sierra", "slate", "sparrow", "spruce", "summit", "swift", "thistle", "tide", "topaz", "tulip",
	"tundra", "valley", "vapor", "violet", "walnut", "willow", "wren", "yarrow", "zephyr", "zinnia",
}

// Label returns "<word>-<8 hex digits>", e.g. "heron-0c41f7aa": 32 random bits, like the first
// group of a UUID, behind a word that is easy to read aloud.
func Label() (string, error) {
	index, err := rand.Int(rand.Reader, big.NewInt(int64(len(words))))
	if err != nil {
		return "", err
	}
	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		return "", err
	}
	return words[index.Int64()] + "-" + hex.EncodeToString(suffix), nil
}
