// Package agentcmd implements `hsulab agent`: the guide and skill that teach coding agents
// (Claude Code, Codex and others) to use the CLI safely, and the prompt people give them.
package agentcmd

import (
	"io"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/skills"
)

// NewCmd returns `hsulab agent`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "agent",
		Short: "Help coding agents use the CLI: guide, skill and prompt",
		Long: `Coding agents such as Claude Code and Codex can work on the website and Portal through
this CLI with the user's own permissions. guide prints the instructions they should follow,
skill install puts the same instructions where agents load skills automatically, and prompt
prints a message to paste into an agent session.

The guide is built into this binary, so it always matches this version.`,
	}
	cmd.AddCommand(newGuideCmd(f), newPromptCmd(f), newSkillCmd(f))
	return cmd
}

func newGuideCmd(f *cmdutil.Factory) *cobra.Command {
	var frontMatter bool
	cmd := &cobra.Command{
		Use:   "guide",
		Short: "Print the agent guide (the hsulab skill) for this CLI version",
		Long: `Print the instructions coding agents follow when they use hsulab: sign-in, output and
exit codes, content and Portal recipes, and what to ask the user before doing.
The text is printed as is; with --output json or yaml it is wrapped as {"guide": "…"}.`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			text := skills.Body()
			if frontMatter {
				text = skills.Document()
			}
			return printText(f, "guide", string(text))
		},
	}
	cmd.Flags().BoolVar(&frontMatter, "front-matter", false, "include the skill's YAML front matter")
	return cmd
}

func newPromptCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "prompt",
		Short: "Print a prompt to paste into a coding agent session",
		Long: `Print the message to start a coding agent session with: it tells the agent to install
the CLI, follow the guide, check the sign-in and ask before publishing, deleting or changing
access. Append your task after the last line.`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return printText(f, "prompt", Prompt)
		},
	}
}

// printText writes text unchanged so it can be read or piped by agents, unless the user
// asked for machine output explicitly, in which case it is one field of an object.
func printText(f *cmdutil.Factory, key, text string) error {
	if f.Output.Format == "" && f.Output.JQ == "" {
		_, err := io.WriteString(f.IOStreams.Out, text)
		return err
	}
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(map[string]string{key: text}, nil)
}
