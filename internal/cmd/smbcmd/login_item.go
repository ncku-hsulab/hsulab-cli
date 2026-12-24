package smbcmd

import (
	"bytes"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/fsutil"
)

// loginItem is the one file that runs `hsulab connect smb mount` when the person signs in. The command ends by itself
// once the folders are connected, so nothing restarts it, and it writes no log.
type loginItem struct {
	path string
	data []byte
}

func (l loginItem) set(on bool) error {
	if !on {
		return fsutil.Remove(l.path)
	}
	if l.ready() {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(l.path, l.data, 0o600)
}

func (l loginItem) ready() bool {
	current, err := os.ReadFile(l.path)
	return err == nil && bytes.Equal(current, l.data)
}

var loginArgs = []string{"connect", "smb", "mount"}

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// launchAgent is the macOS login item. launchd reads it at the next login; loading it now would only repeat the mount
// setup just made.
func launchAgent(home, exe, configDir string) loginItem {
	const label = "net.hsulab.connect-smb"
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>` + label + `</string>
  <key>ProgramArguments</key>
  <array>
`)
	for _, arg := range append([]string{exe}, loginArgs...) {
		b.WriteString("    <string>" + xmlText(arg) + "</string>\n")
	}
	b.WriteString(`  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HSULAB_CONFIG_DIR</key>
    <string>` + xmlText(configDir) + `</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>ProcessType</key>
  <string>Background</string>
</dict>
</plist>
`)
	return loginItem{path: filepath.Join(home, "Library", "LaunchAgents", label+".plist"), data: []byte(b.String())}
}

// desktopAutostart is the XDG autostart entry of a Linux desktop: it runs inside the session, where the secret service
// and gvfs are.
func desktopAutostart(configHome, exe, configDir string) loginItem {
	quote := func(s string) string {
		s = strings.NewReplacer(`\`, `\\\\`, `"`, `\\"`, "`", "\\\\`", "$", `\\$`, "%", "%%").Replace(s)
		return `"` + s + `"`
	}
	line := "env " + quote("HSULAB_CONFIG_DIR="+configDir) + " " + quote(exe) + " " + strings.Join(loginArgs, " ")
	return loginItem{
		path: filepath.Join(configHome, "autostart", "hsulab-connect-smb.desktop"),
		data: []byte("[Desktop Entry]\nType=Application\nName=HsuLab Connect folders\nExec=" + line + "\nNoDisplay=true\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"),
	}
}
