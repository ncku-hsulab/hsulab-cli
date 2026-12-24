package app

import (
	"errors"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// elsewhere names the command for a word that is not a command where it was typed and that the rules in
// suggest would miss or get wrong. Targets that this build does not have are skipped.
var elsewhere = map[string][]string{
	"hsulab whoami":                 {"hsulab auth status"},
	"hsulab status":                 {"hsulab auth status", "hsulab daemon status"},
	"hsulab blog":                   {"hsulab site content"},
	"hsulab news":                   {"hsulab site content"},
	"hsulab page":                   {"hsulab site content"},
	"hsulab member":                 {"hsulab user"},
	"hsulab members":                {"hsulab user"},
	"hsulab tunnel":                 {"hsulab service"},
	"hsulab upgrade":                {"hsulab update"},
	"hsulab connect status":         {"hsulab daemon status", "hsulab connect ssh status"},
	"hsulab connect doctor":         {"hsulab connect ssh status", "hsulab daemon status"},
	"hsulab connect port":           {"hsulab connect dial"},
	"hsulab connect service add":    {"hsulab connect machine service add"},
	"hsulab connect service create": {"hsulab connect machine service add"},
	"hsulab connect service update": {"hsulab connect machine service update"},
	"hsulab connect service remove": {"hsulab connect machine service remove"},
	"hsulab connect service delete": {"hsulab connect machine service remove"},
	"hsulab connect service mount":  {"hsulab connect dial"},
	"hsulab route create":           {"hsulab app create", "hsulab service"},
	"hsulab route add":              {"hsulab app create", "hsulab service"},
}

// synonyms are verbs that different command groups use for the same action.
var synonyms = [][]string{
	{"get", "show", "info", "describe", "view"},
	{"list", "ls"},
	{"remove", "delete", "rm"},
	{"add", "create", "new"},
	{"update", "edit", "set", "change"},
}

const maxSuggestions = 3

// suggest returns the full commands a person or an agent most likely meant by words, which start with something
// that is not a subcommand of group.
func suggest(root, group *cobra.Command, words []string) []string {
	if len(words) == 0 {
		return nil
	}
	word := strings.ToLower(words[0])
	var found []*cobra.Command
	for _, path := range elsewhere[group.CommandPath()+" "+word] {
		if c, rest, err := root.Find(strings.Fields(path)[1:]); err == nil && len(rest) == 0 {
			found = append(found, c)
		}
	}
	if len(found) == 0 {
		found = sameAs(group, word)
	}
	if len(found) == 0 {
		found = shallowest(group, word)
	}
	if len(found) == 0 {
		found = closest(group, word)
	}
	if len(found) == 0 && group != root {
		found = shallowest(root, word)
	}
	if len(found) > maxSuggestions {
		return nil // a word that fits everywhere says nothing; the caller points to --help
	}
	out := make([]string, 0, len(found))
	for _, c := range found {
		for _, next := range words[1:] {
			child := childNamed(c, next)
			if child == nil {
				break
			}
			c = child
		}
		if path := c.CommandPath(); !slices.Contains(out, path) {
			out = append(out, path)
		}
	}
	return out
}

// sameAs finds word among group's own subcommands: singular or plural, or another verb for the same action.
func sameAs(group *cobra.Command, word string) []*cobra.Command {
	var found []*cobra.Command
	for _, c := range group.Commands() {
		if c.IsAvailableCommand() && (named(c, word) || slices.ContainsFunc(synonyms, func(set []string) bool {
			return slices.Contains(set, word) && slices.Contains(set, c.Name())
		})) {
			found = append(found, c)
		}
	}
	return found
}

// closest finds the subcommands of group that word is a typo of.
func closest(group *cobra.Command, word string) []*cobra.Command {
	var found []*cobra.Command
	best := 2
	if len(word) <= 3 {
		best = 1
	}
	for _, c := range group.Commands() {
		if !c.IsAvailableCommand() {
			continue
		}
		d := distance(word, c.Name())
		for _, alias := range c.Aliases {
			d = min(d, distance(word, alias))
		}
		switch {
		case d < best:
			best, found = d, []*cobra.Command{c}
		case d == best:
			found = append(found, c)
		}
	}
	return found
}

// shallowest finds the commands named word below top, at the smallest depth that has any.
func shallowest(top *cobra.Command, word string) []*cobra.Command {
	level := []*cobra.Command{top}
	for len(level) > 0 {
		var found, next []*cobra.Command
		for _, parent := range level {
			for _, c := range parent.Commands() {
				if !c.IsAvailableCommand() {
					continue
				}
				if named(c, word) {
					found = append(found, c)
				}
				next = append(next, c)
			}
		}
		if len(found) > 0 {
			return found
		}
		level = next
	}
	return nil
}

func childNamed(c *cobra.Command, word string) *cobra.Command {
	for _, child := range c.Commands() {
		if child.IsAvailableCommand() && named(child, strings.ToLower(word)) {
			return child
		}
	}
	return nil
}

// named accepts a command's name or alias, singular or plural.
func named(c *cobra.Command, word string) bool {
	singular := strings.TrimSuffix(word, "s")
	return slices.ContainsFunc(append([]string{c.Name()}, c.Aliases...), func(name string) bool {
		return name == word || strings.TrimSuffix(name, "s") == singular
	})
}

// distance is the Levenshtein distance of two short words.
func distance(a, b string) int {
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := range len(a) {
		diagonal := row[0]
		row[0] = i + 1
		for j := range len(b) {
			cost := 1
			if a[i] == b[j] {
				cost = 0
			}
			diagonal, row[j+1] = row[j+1], min(row[j+1]+1, row[j]+1, diagonal+cost)
		}
	}
	return row[len(b)]
}

// commandHint is the next step after an unknown command.
func commandHint(root, group *cobra.Command, words []string) string {
	if found := suggest(root, group, words); len(found) > 0 {
		return msg.T("hint_did_you_mean", "`"+strings.Join(found, "`, `")+"`")
	}
	return msg.T("hint_see_help", group.CommandPath())
}

// positional drops the global flags in front of or between the words of a command line that has no known command.
func positional(args []string) []string {
	var words []string
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; {
		case arg == "-o" || arg == "--output" || arg == "--jq":
			i++
		case strings.HasPrefix(arg, "-"):
		default:
			words = append(words, arg)
		}
	}
	return words
}

// flagError explains a bad flag: the closest flag of cmd, or how the command is used (withNextStep adds that).
func flagError(cmd *cobra.Command, err error) error {
	e := &clierr.Error{Exit: clierr.ExitUsage, Code: "usage", Message: err.Error()}
	var valueless *pflag.ValueRequiredError
	if errors.As(err, &valueless) {
		e.Code = "missing_argument"
		return e
	}
	var unknown *pflag.NotExistError
	if !errors.As(err, &unknown) {
		return e
	}
	e.Code = "unknown_flag"
	name := unknown.GetSpecifiedName()
	if name == "json" {
		e.Hint = msg.T("hint_did_you_mean", "`-o json`")
		return e
	}
	best, meant := 3, ""
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if d := distance(name, f.Name); !f.Hidden && len(name) > 2 && d < best {
			best, meant = d, f.Name
		}
	})
	if meant != "" {
		e.Hint = msg.T("hint_did_you_mean", "`--"+meant+"`")
	}
	return e
}

// withNextStep turns cobra's own errors about the command line into usage errors with a stable code, and gives
// every usage error without a hint one: the command that was meant, or the usage of the one that ran.
func withNextStep(root, ran *cobra.Command, args []string, err error) error {
	if ran == nil {
		return err
	}
	var typed *clierr.Error
	if !errors.As(err, &typed) {
		if group, rest, findErr := root.Find(args); findErr != nil {
			return unknownCommand(root, group, positional(rest))
		}
		code := argumentProblem(ran)
		if code == "" {
			return err
		}
		typed = &clierr.Error{Exit: clierr.ExitUsage, Code: code, Message: err.Error(), Err: err}
	}
	if typed.Exit != clierr.ExitUsage || typed.Hint != "" {
		return err
	}
	e := *typed
	e.Hint = msg.T("hint_usage", ran.UseLine(), ran.CommandPath())
	return &e
}

// argumentProblem says why cobra refused to run cmd: missing_argument (a required flag counts), unexpected_argument
// or usage for flags that do not go together. It is "" when the arguments were fine.
func argumentProblem(cmd *cobra.Command) string {
	args := cmd.Flags().Args()
	switch {
	case cmd.ValidateArgs(args) != nil:
		for range 8 { // more than any command takes
			args = append(args, "x")
			if cmd.ValidateArgs(args) == nil {
				return "missing_argument"
			}
		}
		return "unexpected_argument"
	case cmd.ValidateRequiredFlags() != nil:
		return "missing_argument"
	case cmd.ValidateFlagGroups() != nil:
		return "usage"
	}
	return ""
}

// unknownCommand is the error for words that name no command below group.
func unknownCommand(root, group *cobra.Command, words []string) error {
	word := ""
	if len(words) > 0 {
		word = words[0]
	}
	return &clierr.Error{
		Exit: clierr.ExitUsage, Code: "unknown_command",
		Message: msg.T("unknown_command", word, group.CommandPath()), Hint: commandHint(root, group, words),
	}
}

// catchUnknownSubcommands makes a command group report words that are none of its commands. Cobra answers those with
// the group's help and success, which reads as if something had run. The returned function gives the error, if any,
// after the command line ran. A group on its own, and --help, still print help.
func catchUnknownSubcommands(root *cobra.Command) func() error {
	var found error
	help := root.HelpFunc()
	root.SetHelpFunc(func(cmd *cobra.Command, args []string) {
		asked, _ := cmd.Flags().GetBool("help")
		if words := cmd.Flags().Args(); cmd.HasParent() && !cmd.Runnable() && !asked && len(words) > 0 {
			found = unknownCommand(root, cmd, words)
			return
		}
		help(cmd, args)
	})
	return func() error { return found }
}
