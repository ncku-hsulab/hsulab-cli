//go:build connect2

package app

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/root"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

// The messages of commands that the release build (connect2) does not have.
var otherBuild = []string{"connectcmd.forward_as_admin_only", "sshdoctor."}

// Commands the guide describes before they are merged (branch connect-services). Remove an entry when it exists.
var upcoming = []string{"services", "open", "smb"}

// Words that follow a command group in a sentence.
var prose = []string{"and", "commands", "from", "installed"}

var (
	mention  = regexp.MustCompile(`\bhsulab((?: [a-z][a-z0-9-]*)+)`)
	codeSpan = regexp.MustCompile("(?m)`(?:HSULAB_[A-Z_]+=\\S+ )?hsulab ([^`]+)`|^\\s*(?:\\$ )?hsulab ([^\n]+)$")
	flagWord = regexp.MustCompile(`(?:^|[\s\[(])--([a-z][a-z0-9-]*)`)
	comment  = regexp.MustCompile(`\s{2,}\S.*$|\s#.*$`)
)

// Help, examples, messages and the agent guide name only commands and flags that exist.
func TestCommandReferencesExist(t *testing.T) {
	cmd := root.New(NewFactory())
	texts := map[string]string{}
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		text := c.Short + "\n" + c.Long + "\n" + c.Example
		c.LocalFlags().VisitAll(func(f *pflag.Flag) {
			text += "\n(" + f.Usage + ")"
			if strings.Contains(f.Usage, "`hsulab") {
				t.Errorf("%s --%s: a command in backquotes becomes the flag's placeholder in --help", c.CommandPath(), f.Name)
			}
		})
		texts["help of "+c.CommandPath()] = text
		for _, child := range c.Commands() {
			walk(child)
		}
	}
	walk(cmd)
	for _, e := range i18n.All() {
		name := e.Catalog + "." + e.Key
		if !slices.ContainsFunc(otherBuild, func(prefix string) bool { return strings.HasPrefix(name, prefix) }) {
			texts["message "+name] = e.Text.En + "\n" + e.Text.Zh
		}
	}
	for _, file := range []string{"skills/hsulab/SKILL.md", "README.md", "docs/AUTHENTICATION.md", "docs/CONTENT.md", "docs/DAEMON.md"} {
		data, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(file)))
		if err != nil {
			t.Fatal(err)
		}
		texts[file] = strings.ReplaceAll(string(data), "\r\n", "\n")
	}
	for _, name := range upcoming {
		if c, _ := resolve(cmd, []string{"connect", name}); c.Name() == name {
			t.Errorf("hsulab connect %s exists: remove it from upcoming", name)
		}
	}
	for where, text := range texts {
		text = strings.ReplaceAll(text, "\\\n", " ")
		for _, m := range mention.FindAllStringSubmatch(text, -1) {
			words := strings.Fields(m[1])
			c, rest := resolve(cmd, words)
			if c != cmd && !c.Runnable() && len(rest) > 0 && !slices.Contains(prose, rest[0]) &&
				(c.CommandPath() != "hsulab connect" || !slices.Contains(upcoming, rest[0])) {
				t.Errorf("%s: no command %q in %q", where, strings.Join(rest, " "), c.CommandPath())
			}
		}
		for _, m := range codeSpan.FindAllStringSubmatch(text, -1) {
			line := comment.ReplaceAllString(m[1]+m[2], "")
			c, _ := resolve(cmd, strings.Fields(line))
			if c == cmd {
				if first := strings.Fields(line)[0]; regexp.MustCompile(`^[a-z]+$`).MatchString(first) && m[1] != "" {
					t.Errorf("%s: no command `hsulab %s`", where, line)
				}
				continue
			}
			for _, f := range flagWord.FindAllStringSubmatch(line, -1) {
				if name := f[1]; name != "help" && c.Flags().Lookup(name) == nil && c.InheritedFlags().Lookup(name) == nil {
					t.Errorf("%s: %q has no flag --%s", where, c.CommandPath(), name)
				}
			}
		}
	}
}

// resolve follows words into the command tree, hidden commands included.
func resolve(c *cobra.Command, words []string) (*cobra.Command, []string) {
	for len(words) > 0 {
		word, _, _ := strings.Cut(strings.TrimRight(words[0], ".,;:)"), "|")
		i := slices.IndexFunc(c.Commands(), func(child *cobra.Command) bool { return child.Name() == word || child.HasAlias(word) })
		if i < 0 {
			break
		}
		c, words = c.Commands()[i], words[1:]
	}
	return c, words
}

func TestSuggestions(t *testing.T) {
	cmd := root.New(NewFactory())
	for from, paths := range elsewhere {
		for _, path := range paths {
			if _, rest := resolve(cmd, strings.Fields(path)[1:]); len(rest) != 0 {
				t.Errorf("%s: no command %q", from, path)
			}
		}
		if _, rest := resolve(cmd, strings.Fields(from)[1:]); len(rest) == 0 {
			t.Errorf("%s is a command now", from)
		}
	}
	for typed, want := range map[string]string{
		"machine list":             "hsulab connect machine list",
		"machines show gpu1":       "hsulab connect machine show",
		"ssh setup gpu1":           "hsulab connect ssh setup",
		"login":                    "hsulab auth login",
		"expos 80":                 "hsulab service",
		"publication list":         "hsulab site publication list",
		"blog list":                "hsulab site content list",
		"connect machnie list":     "hsulab connect machine list",
		"connect mesh gpu1":        "hsulab connect machine mesh",
		"connect machine lst":      "hsulab connect machine list",
		"connect machine get gpu1": "hsulab connect machine show",
		"connect machine delete x": "hsulab connect machine remove",
		"connect list":             "hsulab connect machine list, hsulab connect service list",
		"connect service add":      "hsulab connect machine service add",
		"app remove wiki":          "hsulab app delete",
		"connect machine nonsense": "",
		"completely-unknown":       "",
		"list":                     "",
	} {
		group, rest := resolve(cmd, strings.Fields(typed))
		if got := strings.Join(suggest(cmd, group, rest), ", "); got != want {
			t.Errorf("%s: suggested %q, want %q", typed, got, want)
		}
	}
}
