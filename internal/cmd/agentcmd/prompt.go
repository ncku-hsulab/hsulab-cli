package agentcmd

// Prompt is the message people paste into a coding agent session. The same text is shown on
// the website and in the Portal; keep them identical.
const Prompt = "You can work on the HsuLab lab website and Portal through the `hsulab` CLI.\n" +
	"\n" +
	"1. Run `hsulab version`. If it is missing, install it:\n" +
	"   macOS/Linux: curl -fsSL https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.sh | sh\n" +
	"   Windows (PowerShell): irm https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.ps1 | iex\n" +
	"2. Run `hsulab agent guide` and follow it. The same guide is at https://github.com/ncku-hsulab/hsulab-cli/blob/main/skills/hsulab/SKILL.md\n" +
	"3. Run `hsulab auth status`. If I am not signed in, ask me to run `hsulab auth login` myself. Never ask for or handle my passwords, codes or tokens.\n" +
	"4. Before you publish, delete, or change access or SSO settings, show me exactly what will change and wait for my OK.\n" +
	"\n" +
	"My task:\n"
